program rn;

{$mode objfpc}{$H+}

uses
  SysUtils, Classes, Types(* for tstringdynarray *), IniFiles, BaseUnix, Unix, Sockets, StrUtils,
  dns_packet, v6alt_codec;

const
  BUF_SIZE = 4096;
  MAX_DNS_TCP_MESSAGE = 65535;
  MAX_TCP_CLIENTS = 64;
  MAX_TCP_BUFFER = 262144;
  TCP_IDLE_SECONDS = 15;
  TCP_BACKLOG = 64;
  UPSTREAM_TIMEOUT_SECONDS = 2;
  {$ifdef linux}
  TCP_SEND_FLAGS = MSG_NOSIGNAL; { avoid SIGPIPE on disconnected Linux peers }
  {$else}
  TCP_SEND_FLAGS = 0;
  {$endif}
  {$ifdef freebsd}
  RN_SO_NOSIGPIPE = $0800; { FreeBSD sys/sys/socket.h }
  {$endif}
  DEFAULT_CONFIG_FILE = '/etc/rn.conf';
  DEFAULT_LOG_FILE = '/var/log/rn.log';
  DEFAULT_BIND4 = '127.0.0.1';
  DEFAULT_BIND6 = '::1';
  ANY_BIND4 = '0.0.0.0';
  ANY_BIND6 = '::';
  DEFAULT_TTL = 60;

type
  TStringArray = array of AnsiString;
  TSockAddrBuf = packed array[0..127] of Byte;
  TServerKind = (skIPv4, skIPv6);
  TTransport = (trUDP, trTCP);

  TUpstream = record
    Host: AnsiString;
    Port: Word;
    Kind: TServerKind;
    Addr4: TInetSockAddr;
    Addr6: TInetSockAddr6;
  end;
  TUpstreamArray = array of TUpstream;

  TListener = record
    Sock: LongInt;
    Kind: TServerKind;
    Transport: TTransport;
    AddrText: AnsiString;
    Port: Word;
  end;
  TListenerArray = array of TListener;

  TTCPClient = record
    Sock: LongInt;
    Input: TBytes;
    Output: TBytes;
    Sent: Integer;
    LastActive: TDateTime;
    Desc: AnsiString;
  end;
  TTCPClientArray = array of TTCPClient;

var
  ListenPort: Word = 53;
  Upstreams: TUpstreamArray;
  Listeners: TListenerArray;
  TCPClients: TTCPClientArray;
  Bind4List: TStringArray;
  Bind6List: TStringArray;
  LogFilePath: AnsiString = DEFAULT_LOG_FILE;
  LogQueries: Boolean = False;

procedure SetSingleString(var Arr: TStringArray; const S: AnsiString);
begin
  SetLength(Arr, 1);
  Arr[0] := Trim(S);
end;

procedure AddString(var Arr: TStringArray; const S: AnsiString);
var
  N: Integer;
  T: AnsiString;
begin
  T := Trim(S);
  if T = '' then
    Exit;
  N := Length(Arr);
  SetLength(Arr, N + 1);
  Arr[N] := T;
end;


procedure SplitCSVToArray(const S: AnsiString; var Arr: TStringArray);
var
  Parts: TStringDynArray;
  I: Integer;
  Item: AnsiString;
begin
  Parts := SplitString(S, ',');
  for I := 0 to High(Parts) do
  begin
    Item := Trim(Parts[I]);
    if Item <> '' then
      AddString(Arr, Item);
  end;
end;

procedure SetListenLocal;
begin
  SetSingleString(Bind4List, DEFAULT_BIND4);
  SetSingleString(Bind6List, DEFAULT_BIND6);
end;

procedure SetListenAll;
begin
  SetSingleString(Bind4List, ANY_BIND4);
  SetSingleString(Bind6List, ANY_BIND6);
end;

procedure LogLine(const Msg: AnsiString; ToStdErr: Boolean = False);
var
  F: TextFile;
  Line: AnsiString;
begin
  Line := FormatDateTime('yyyy-mm-dd hh:nn:ss', Now) + ' ' + Msg;
  if ToStdErr then
    Writeln(StdErr, Line)
  else
    Writeln(Line);

  if LogFilePath <> '' then
  begin
    AssignFile(F, LogFilePath);
    {$I-}
    if FileExists(LogFilePath) then
      Append(F)
    else
      Rewrite(F);
    if IOResult = 0 then
    begin
      Writeln(F, Line);
      CloseFile(F);
    end;
    {$I+}
  end;
end;

procedure Usage;
begin
  Writeln('rn - local .v6.alt DNS responder + UDP/TCP DNS forwarder');
  Writeln('');
  Writeln('Usage:');
  Writeln('  rn <port> <upstream[:port]> [upstream[:port] ...] [options]');
  Writeln('  rn -c [config-file] [options]');
  Writeln('  rn -h | --help');
  Writeln('');
  Writeln('Options:');
  Writeln('  --listen-all        Bind IPv4 to 0.0.0.0 and IPv6 to ::');
  Writeln('  --bind4=<addr>      Add one IPv4 bind address (can be repeated)');
  Writeln('  --bind6=<addr>      Add one IPv6 bind address (can be repeated)');
  Writeln('  --log-file=<path>   Override log file path');
  Writeln('  --log-queries       Enable query logging');
  Writeln('  --no-log-queries    Disable query logging');
  Writeln('');
  Writeln('Config file keys:');
  Writeln('  [server]');
  Writeln('    port=53');
  Writeln('    listen_mode=local|all');
  Writeln('    bind_ipv4=127.0.0.1, 10.0.0.5');
  Writeln('    bind_ipv6=::1, 200:ffff::1');
  Writeln('  [upstreams]');
  Writeln('    dns=1.1.1.1, 8.8.8.8, [2606:4700:4700::1111]:53');
  Writeln('  [logging]');
  Writeln('    file=/var/log/rn.log');
  Writeln('    queries=true|false');
end;

function ParsePort(const S: AnsiString; out P: Word): Boolean;
var
  N: Integer;
begin
  Result := TryStrToInt(S, N) and (N >= 1) and (N <= 65535);
  if Result then
    P := N;
end;

function ParseBoolText(const S: string; Default: Boolean): Boolean;
var
  L: string;
begin
  L := LowerCase(Trim(S));
  if (L = '1') or (L = 'true') or (L = 'yes') or (L = 'on') then
    Exit(True);
  if (L = '0') or (L = 'false') or (L = 'no') or (L = 'off') then
    Exit(False);
  Result := Default;
end;

function ParseUpstreamSpec(const Spec: AnsiString; out U: TUpstream): Boolean;
var
  HostPart, PortPart: AnsiString;
  P: SizeInt;
begin
  Result := False;
  FillChar(U, SizeOf(U), 0);
  U.Port := 53;

  if (Spec <> '') and (Spec[1] = '[') then
  begin
    P := Pos(']', Spec);
    if P <= 0 then Exit;
    HostPart := Copy(Spec, 2, P - 2);
    if (P < Length(Spec)) and (Spec[P + 1] = ':') then
      PortPart := Copy(Spec, P + 2, MaxInt);
  end
  else
  begin
    if (Pos(':', Spec) > 0) and (Pos(':', Copy(Spec, Pos(':', Spec) + 1, MaxInt)) > 0) then
      HostPart := Spec
    else if Pos(':', Spec) > 0 then
    begin
      P := Pos(':', Spec);
      HostPart := Copy(Spec, 1, P - 1);
      PortPart := Copy(Spec, P + 1, MaxInt);
    end
    else
      HostPart := Spec;
  end;

  if HostPart = '' then
    Exit;
  if (PortPart <> '') and not ParsePort(PortPart, U.Port) then
    Exit;

  U.Host := HostPart;
  if Pos(':', HostPart) > 0 then
  begin
    U.Kind := skIPv6;
    FillChar(U.Addr6, SizeOf(U.Addr6), 0);
    U.Addr6.sin6_family := AF_INET6;
    U.Addr6.sin6_port := htons(U.Port);
    U.Addr6.sin6_addr := StrToHostAddr6(HostPart);
  end
  else
  begin
    U.Kind := skIPv4;
    FillChar(U.Addr4, SizeOf(U.Addr4), 0);
    U.Addr4.sin_family := AF_INET;
    U.Addr4.sin_port := htons(U.Port);
    U.Addr4.sin_addr := StrToNetAddr(HostPart);
  end;

  Result := True;
end;

procedure AddUpstream(const Spec: AnsiString);
var
  U: TUpstream;
  N: Integer;
begin
  if not ParseUpstreamSpec(Spec, U) then
  begin
    LogLine('Invalid upstream: ' + Spec, True);
    Halt(1);
  end;
  N := Length(Upstreams);
  SetLength(Upstreams, N + 1);
  Upstreams[N] := U;
end;

function TransportText(Transport: TTransport): AnsiString;
begin
  if Transport = trTCP then Result := 'TCP' else Result := 'UDP';
end;

function BindIPv4(const IP: AnsiString; Port: Word; Transport: TTransport;
  out Sock: LongInt): Boolean;
var
  Addr: TInetSockAddr;
  Opt, E, SockType: LongInt;
begin
  Result := False;
  SockType := SOCK_DGRAM;
  if Transport = trTCP then SockType := SOCK_STREAM;
  Sock := fpsocket(AF_INET, SockType, 0);
  if Sock < 0 then
  begin
    E := fpgeterrno;
    LogLine('IPv4 ' + TransportText(Transport) + ' socket() failed: ' +
      IntToStr(E) + ' ' + SysErrorMessage(E), True);
    Exit;
  end;

  Opt := 1;
  fpsetsockopt(Sock, SOL_SOCKET, SO_REUSEADDR, @Opt, SizeOf(Opt));

  FillChar(Addr, SizeOf(Addr), 0);
  Addr.sin_family := AF_INET;
  Addr.sin_port := htons(Port);
  Addr.sin_addr := StrToNetAddr(IP);

  if fpbind(Sock, @Addr, SizeOf(Addr)) <> 0 then
  begin
    E := fpgeterrno;
    LogLine('IPv4 ' + TransportText(Transport) + ' bind(' + IP + ':' +
      IntToStr(Port) + ') failed: ' + IntToStr(E) + ' ' + SysErrorMessage(E), True);
    FpClose(Sock);
    Sock := -1;
    Exit;
  end;

  if (Transport = trTCP) and (fplisten(Sock, TCP_BACKLOG) <> 0) then
  begin
    E := fpgeterrno;
    LogLine('IPv4 listen(' + IP + ':' + IntToStr(Port) + ') failed: ' +
      IntToStr(E) + ' ' + SysErrorMessage(E), True);
    FpClose(Sock);
    Sock := -1;
    Exit;
  end;

  Result := True;
end;

function BindIPv6(const IP: AnsiString; Port: Word; Transport: TTransport;
  out Sock: LongInt): Boolean;
var
  Addr: TInetSockAddr6;
  Opt, E, SockType: LongInt;
begin
  Result := False;
  SockType := SOCK_DGRAM;
  if Transport = trTCP then SockType := SOCK_STREAM;
  Sock := fpsocket(AF_INET6, SockType, 0);
  if Sock < 0 then
  begin
    E := fpgeterrno;
    LogLine('IPv6 ' + TransportText(Transport) + ' socket() failed: ' +
      IntToStr(E) + ' ' + SysErrorMessage(E), True);
    Exit;
  end;

  Opt := 1;
  fpsetsockopt(Sock, SOL_SOCKET, SO_REUSEADDR, @Opt, SizeOf(Opt));
  {$ifdef IPV6_V6ONLY}
  fpsetsockopt(Sock, IPPROTO_IPV6, IPV6_V6ONLY, @Opt, SizeOf(Opt));
  {$endif}
  {$ifdef freebsd}
  if Transport = trTCP then
    fpsetsockopt(Sock, SOL_SOCKET, RN_SO_NOSIGPIPE, @Opt, SizeOf(Opt));
  {$endif}

  FillChar(Addr, SizeOf(Addr), 0);
  Addr.sin6_family := AF_INET6;
  Addr.sin6_port := htons(Port);
  Addr.sin6_addr := StrToHostAddr6(IP);

  if fpbind(Sock, @Addr, SizeOf(Addr)) <> 0 then
  begin
    E := fpgeterrno;
    LogLine('IPv6 ' + TransportText(Transport) + ' bind([' + IP + ']:' +
      IntToStr(Port) + ') failed: ' + IntToStr(E) + ' ' + SysErrorMessage(E), True);
    FpClose(Sock);
    Sock := -1;
    Exit;
  end;

  if (Transport = trTCP) and (fplisten(Sock, TCP_BACKLOG) <> 0) then
  begin
    E := fpgeterrno;
    LogLine('IPv6 listen([' + IP + ']:' + IntToStr(Port) + ') failed: ' +
      IntToStr(E) + ' ' + SysErrorMessage(E), True);
    FpClose(Sock);
    Sock := -1;
    Exit;
  end;

  Result := True;
end;

procedure AddListener(Kind: TServerKind; Transport: TTransport;
  const AddrText: AnsiString; Port: Word; Sock: LongInt);
var
  N: Integer;
begin
  N := Length(Listeners);
  SetLength(Listeners, N + 1);
  Listeners[N].Sock := Sock;
  Listeners[N].Kind := Kind;
  Listeners[N].Transport := Transport;
  Listeners[N].AddrText := AddrText;
  Listeners[N].Port := Port;
end;

procedure SetupListeners;
var
  I: Integer;
  Sock: LongInt;
begin
  SetLength(Listeners, 0);
  for I := 0 to High(Bind4List) do
  begin
    if BindIPv4(Bind4List[I], ListenPort, trUDP, Sock) then
      AddListener(skIPv4, trUDP, Bind4List[I], ListenPort, Sock);
    if BindIPv4(Bind4List[I], ListenPort, trTCP, Sock) then
      AddListener(skIPv4, trTCP, Bind4List[I], ListenPort, Sock);
  end;
  for I := 0 to High(Bind6List) do
  begin
    if BindIPv6(Bind6List[I], ListenPort, trUDP, Sock) then
      AddListener(skIPv6, trUDP, Bind6List[I], ListenPort, Sock);
    if BindIPv6(Bind6List[I], ListenPort, trTCP, Sock) then
      AddListener(skIPv6, trTCP, Bind6List[I], ListenPort, Sock);
  end;

  if Length(Listeners) = 0 then
  begin
    LogLine('Could not bind any listening sockets on port ' +
      IntToStr(ListenPort), True);
    Halt(1);
  end;
end;

procedure LoadConfig(const FileName: AnsiString);
var
  Ini: TIniFile;
  Values: TStringList;
  I: Integer;
  S, Key, ListenMode: String;
  Bind4Temp, Bind6Temp, DNSTemp: TStringArray;
begin
  if not FileExists(FileName) then
  begin
    LogLine('Config file not found: ' + FileName, True);
    Halt(1);
  end;

  Ini := TIniFile.Create(FileName);
  Values := TStringList.Create;
  SetLength(Bind4Temp, 0);
  SetLength(Bind6Temp, 0);
  SetLength(DNSTemp, 0);
  try
    ListenPort := Ini.ReadInteger('server', 'port', 53);

    ListenMode := LowerCase(Trim(Ini.ReadString('server', 'listen_mode', 'local')));
    if ListenMode = 'all' then
      SetListenAll
    else
      SetListenLocal;

    Ini.ReadSectionValues('server', Values);
    for I := 0 to Values.Count - 1 do
    begin
      Key := LowerCase(Trim(Values.Names[I]));
      S := Trim(Values.ValueFromIndex[I]);
      if S = '' then
        Continue;
      if Key = 'bind_ipv4' then
        SplitCSVToArray(S, Bind4Temp)
      else if Key = 'bind_ipv6' then
        SplitCSVToArray(S, Bind6Temp);
    end;

    if Length(Bind4Temp) > 0 then
      Bind4List := Copy(Bind4Temp, 0, Length(Bind4Temp));
    if Length(Bind6Temp) > 0 then
      Bind6List := Copy(Bind6Temp, 0, Length(Bind6Temp));

    LogFilePath := Trim(Ini.ReadString('logging', 'file', DEFAULT_LOG_FILE));
    LogQueries := ParseBoolText(Ini.ReadString('logging', 'queries', 'false'), False);

    Values.Clear;
    Ini.ReadSectionValues('upstreams', Values);
    for I := 0 to Values.Count - 1 do
    begin
      Key := LowerCase(Trim(Values.Names[I]));
      S := Trim(Values.ValueFromIndex[I]);
      if (Key = 'dns') and (S <> '') then
        SplitCSVToArray(S, DNSTemp);
    end;

    for I := 0 to High(DNSTemp) do
      AddUpstream(DNSTemp[I]);
  finally
    Values.Free;
    Ini.Free;
  end;
end;

function QTypeToText(QType: Word): string;
begin
  case QType of
    DNS_TYPE_A: Result := 'A';
    DNS_TYPE_AAAA: Result := 'AAAA';
    DNS_TYPE_PTR: Result := 'PTR';
    DNS_TYPE_ANY: Result := 'ANY';
  else
    Result := IntToStr(QType);
  end;
end;

function ForwardQueryUDP(const Packet: array of Byte; PacketLen: Integer; out Reply: TBytes): Integer;
var
  I, S, R: Integer;
  FromBuf: TSockAddrBuf;
  AddrLen: TSockLen;
  TV: TTimeVal;
begin
  Result := 0;
  SetLength(Reply, 0);

  for I := 0 to High(Upstreams) do
  begin
    if Upstreams[I].Kind = skIPv4 then
      S := fpsocket(AF_INET, SOCK_DGRAM, 0)
    else
      S := fpsocket(AF_INET6, SOCK_DGRAM, 0);
    if S < 0 then
      Continue;

    TV.tv_sec := 2;
    TV.tv_usec := 0;
    fpsetsockopt(S, SOL_SOCKET, SO_RCVTIMEO, @TV, SizeOf(TV));
    fpsetsockopt(S, SOL_SOCKET, SO_SNDTIMEO, @TV, SizeOf(TV));

    if Upstreams[I].Kind = skIPv4 then
      R := fpsendto(S, @Packet[0], PacketLen, 0, @Upstreams[I].Addr4, SizeOf(Upstreams[I].Addr4))
    else
      R := fpsendto(S, @Packet[0], PacketLen, 0, @Upstreams[I].Addr6, SizeOf(Upstreams[I].Addr6));

    if R = PacketLen then
    begin
      SetLength(Reply, BUF_SIZE);
      AddrLen := SizeOf(FromBuf);
      R := fprecvfrom(S, @Reply[0], Length(Reply), 0, @FromBuf[0], @AddrLen);
      if R > 0 then
      begin
        SetLength(Reply, R);
        FpClose(S);
        Exit(R);
      end;
    end;

    FpClose(S);
  end;
end;

{ DNS messages over TCP are prefixed by a 16-bit big-endian length (RFC 7766). }
function SendAllTCP(Sock: LongInt; const Data; Count: Integer): Boolean;
var
  P: PByte;
  Done, N: Integer;
begin
  Result := False;
  P := @Data;
  Done := 0;
  while Done < Count do
  begin
    N := fpsend(Sock, P + Done, Count - Done, TCP_SEND_FLAGS);
    if N <= 0 then Exit;
    Inc(Done, N);
  end;
  Result := True;
end;

function RecvAllTCP(Sock: LongInt; var Data; Count: Integer): Boolean;
var
  P: PByte;
  Done, N: Integer;
begin
  Result := False;
  P := @Data;
  Done := 0;
  while Done < Count do
  begin
    N := fprecv(Sock, P + Done, Count - Done, 0);
    if N <= 0 then Exit;
    Inc(Done, N);
  end;
  Result := True;
end;

{ Bound TCP connect time as well as the subsequent send/recv operations. }
function ConnectToUpstream(Sock: LongInt; const U: TUpstream): Boolean;
var
  Flags, R, ErrorCode: LongInt;
  ErrorLen: TSockLen;
  WriteFds: TFDSet;
  TV: TTimeVal;
begin
  Result := False;
  Flags := fpfcntl(Sock, F_GETFL, 0);
  if Flags < 0 then Exit;
  if fpfcntl(Sock, F_SETFL, Flags or O_NONBLOCK) < 0 then Exit;

  if U.Kind = skIPv4 then
    R := fpconnect(Sock, @U.Addr4, SizeOf(U.Addr4))
  else
    R := fpconnect(Sock, @U.Addr6, SizeOf(U.Addr6));

  if R <> 0 then
  begin
    fpFD_ZERO(WriteFds);
    fpFD_SET(Sock, WriteFds);
    TV.tv_sec := UPSTREAM_TIMEOUT_SECONDS;
    TV.tv_usec := 0;
    if fpselect(Sock + 1, nil, @WriteFds, nil, @TV) <= 0 then Exit;
    ErrorCode := 0;
    ErrorLen := SizeOf(ErrorCode);
    if (fpgetsockopt(Sock, SOL_SOCKET, SO_ERROR, @ErrorCode, @ErrorLen) <> 0)
      or (ErrorCode <> 0) then Exit;
  end;

  if fpfcntl(Sock, F_SETFL, Flags) < 0 then Exit;
  Result := True;
end;

function ForwardQueryTCP(const Packet: array of Byte; PacketLen: Integer;
  out Reply: TBytes): Integer;
var
  I, S, MsgLen: Integer;
  Prefix: array[0..1] of Byte;
  TV: TTimeVal;
  Opt: LongInt;
begin
  Result := 0;
  SetLength(Reply, 0);
  if (PacketLen <= 0) or (PacketLen > MAX_DNS_TCP_MESSAGE) then Exit;

  for I := 0 to High(Upstreams) do
  begin
    if Upstreams[I].Kind = skIPv4 then
      S := fpsocket(AF_INET, SOCK_STREAM, 0)
    else
      S := fpsocket(AF_INET6, SOCK_STREAM, 0);
    if S < 0 then Continue;

    {$ifdef freebsd}
    Opt := 1;
    fpsetsockopt(S, SOL_SOCKET, RN_SO_NOSIGPIPE, @Opt, SizeOf(Opt));
    {$endif}
    TV.tv_sec := UPSTREAM_TIMEOUT_SECONDS;
    TV.tv_usec := 0;
    fpsetsockopt(S, SOL_SOCKET, SO_RCVTIMEO, @TV, SizeOf(TV));
    fpsetsockopt(S, SOL_SOCKET, SO_SNDTIMEO, @TV, SizeOf(TV));

    Prefix[0] := Byte(PacketLen shr 8);
    Prefix[1] := Byte(PacketLen and $FF);
    if ConnectToUpstream(S, Upstreams[I]) and
      SendAllTCP(S, Prefix, SizeOf(Prefix)) and
      SendAllTCP(S, Packet[0], PacketLen) and
      RecvAllTCP(S, Prefix, SizeOf(Prefix)) then
    begin
      MsgLen := (Integer(Prefix[0]) shl 8) or Integer(Prefix[1]);
      if (MsgLen >= 12) and (MsgLen <= MAX_DNS_TCP_MESSAGE) then
      begin
        SetLength(Reply, MsgLen);
        if RecvAllTCP(S, Reply[0], MsgLen) then
        begin
          FpClose(S);
          Exit(MsgLen);
        end;
      end;
    end;
    FpClose(S);
  end;
  SetLength(Reply, 0);
end;

{ Shared DNS resolution path for both UDP datagrams and framed TCP messages. }
function ProcessDNSQuery(const Buf: array of Byte; N: Integer;
  const ListenerDesc: AnsiString; ViaTCP: Boolean; out Resp: TBytes): Integer;
var
  ID, Flags: Word;
  Q: TDNSQuestion;
  IPv6: TIPv6Bytes;
  PtrName: AnsiString;
begin
  Result := 0;
  SetLength(Resp, 0);
  if (N < 12) or not ParseDNSQuestion(Buf[0], N, ID, Flags, Q) then
  begin
    LogLine('Malformed DNS packet on ' + ListenerDesc, True);
    Exit;
  end;

  if LogQueries then
    LogLine('Query ' + QTypeToText(Q.QType) + ' ' + Q.QName + ' via ' + ListenerDesc);

  if (Q.QClass = DNS_CLASS_IN) and IsV6AltName(Q.QName) then
  begin
    if TryDecodeV6AltHost(Q.QName, IPv6) then
    begin
      if Q.QType in [DNS_TYPE_AAAA, DNS_TYPE_ANY] then
        Result := BuildAAAAResponse(Buf[0], N, Q, IPv6, DEFAULT_TTL, Resp)
      else
        Result := BuildNoDataResponse(Buf[0], N, Q, DNS_RCODE_NOERROR, Resp);
      if LogQueries then
        LogLine('Local AAAA ' + Q.QName + ' -> ' + IPv6BytesToText(IPv6));
    end
    else
    begin
      Result := BuildNoDataResponse(Buf[0], N, Q, DNS_RCODE_NXDOMAIN, Resp);
      if LogQueries then LogLine('NXDOMAIN ' + Q.QName);
    end;
    Exit;
  end;

  if (Q.QClass = DNS_CLASS_IN) and IsIP6ArpaName(Q.QName) then
  begin
    if TryParseIP6ArpaQName(Q.QName, IPv6) then
    begin
      PtrName := IPv6BytesToV6AltHost(IPv6);
      if Q.QType in [DNS_TYPE_PTR, DNS_TYPE_ANY] then
        Result := BuildPTRResponse(Buf[0], N, Q, PtrName, DEFAULT_TTL, Resp)
      else
        Result := BuildNoDataResponse(Buf[0], N, Q, DNS_RCODE_NOERROR, Resp);
      if LogQueries then
        LogLine('Local PTR ' + IPv6BytesToText(IPv6) + ' -> ' + PtrName);
      Exit;
    end;
  end;

  if Length(Upstreams) > 0 then
  begin
    if ViaTCP then
      Result := ForwardQueryTCP(Buf, N, Resp)
    else
      Result := ForwardQueryUDP(Buf, N, Resp);
    if Result > 0 then
    begin
      if LogQueries then
        LogLine('Forwarded ' + QTypeToText(Q.QType) + ' ' + Q.QName);
      Exit;
    end;
  end;

  if LogQueries then
    LogLine('SERVFAIL ' + QTypeToText(Q.QType) + ' ' + Q.QName, True);
  Result := BuildNoDataResponse(Buf[0], N, Q, DNS_RCODE_SERVFAIL, Resp);
end;

procedure HandleOneUDP(Sock: LongInt; const ListenerDesc: AnsiString);
var
  PeerBuf: TSockAddrBuf;
  PeerLen: TSockLen;
  Buf: array[0..BUF_SIZE - 1] of Byte;
  N, RespLen: Integer;
  Resp: TBytes;
begin
  PeerLen := SizeOf(PeerBuf);
  N := fprecvfrom(Sock, @Buf[0], SizeOf(Buf), 0, @PeerBuf[0], @PeerLen);
  if N <= 0 then Exit;
  RespLen := ProcessDNSQuery(Buf, N, ListenerDesc + ' UDP', False, Resp);
  if RespLen > 0 then
    fpsendto(Sock, @Resp[0], RespLen, 0, @PeerBuf[0], PeerLen);
end;

procedure CloseTCPClient(Index: Integer);
begin
  if TCPClients[Index].Sock >= 0 then
    FpClose(TCPClients[Index].Sock);
  TCPClients[Index].Sock := -1;
  SetLength(TCPClients[Index].Input, 0);
  SetLength(TCPClients[Index].Output, 0);
end;

{ Consume complete length-prefixed messages; incomplete messages remain buffered. }
procedure ProcessTCPFrames(Index: Integer);
var
  MsgLen, Remaining, RespLen, OldSize: Integer;
  Packet, Resp: TBytes;
begin
  while (TCPClients[Index].Sock >= 0) and
        (Length(TCPClients[Index].Input) >= 2) do
  begin
    MsgLen := (Integer(TCPClients[Index].Input[0]) shl 8) or
      Integer(TCPClients[Index].Input[1]);
    if MsgLen = 0 then
    begin
      CloseTCPClient(Index);
      Exit;
    end;
    if Length(TCPClients[Index].Input) < MsgLen + 2 then Exit;

    SetLength(Packet, MsgLen);
    Move(TCPClients[Index].Input[2], Packet[0], MsgLen);
    Remaining := Length(TCPClients[Index].Input) - MsgLen - 2;
    if Remaining > 0 then
      Move(TCPClients[Index].Input[MsgLen + 2], TCPClients[Index].Input[0], Remaining);
    SetLength(TCPClients[Index].Input, Remaining);

    RespLen := ProcessDNSQuery(Packet, MsgLen, TCPClients[Index].Desc + ' TCP', True, Resp);
    if RespLen <= 0 then Continue;
    OldSize := Length(TCPClients[Index].Output);
    if (RespLen > MAX_DNS_TCP_MESSAGE) or
       (OldSize + RespLen + 2 > MAX_TCP_BUFFER) then
    begin
      CloseTCPClient(Index);
      Exit;
    end;
    SetLength(TCPClients[Index].Output, OldSize + RespLen + 2);
    TCPClients[Index].Output[OldSize] := Byte(RespLen shr 8);
    TCPClients[Index].Output[OldSize + 1] := Byte(RespLen and $FF);
    Move(Resp[0], TCPClients[Index].Output[OldSize + 2], RespLen);
  end;
end;

procedure HandleTCPRead(Index: Integer);
var
  Buf: array[0..BUF_SIZE - 1] of Byte;
  N, OldSize: Integer;
begin
  N := fprecv(TCPClients[Index].Sock, @Buf[0], SizeOf(Buf), 0);
  if N <= 0 then
  begin
    CloseTCPClient(Index);
    Exit;
  end;
  TCPClients[Index].LastActive := Now;
  OldSize := Length(TCPClients[Index].Input);
  if OldSize + N > MAX_TCP_BUFFER then
  begin
    CloseTCPClient(Index);
    Exit;
  end;
  SetLength(TCPClients[Index].Input, OldSize + N);
  Move(Buf[0], TCPClients[Index].Input[OldSize], N);
  ProcessTCPFrames(Index);
end;

procedure HandleTCPWrite(Index: Integer);
var
  N: Integer;
begin
  N := fpsend(TCPClients[Index].Sock,
    @TCPClients[Index].Output[TCPClients[Index].Sent],
    Length(TCPClients[Index].Output) - TCPClients[Index].Sent, TCP_SEND_FLAGS);
  if N <= 0 then
  begin
    CloseTCPClient(Index);
    Exit;
  end;
  TCPClients[Index].LastActive := Now;
  Inc(TCPClients[Index].Sent, N);
  if TCPClients[Index].Sent = Length(TCPClients[Index].Output) then
  begin
    TCPClients[Index].Sent := 0;
    SetLength(TCPClients[Index].Output, 0);
  end;
end;

procedure HandleTCPAccept(const Listener: TListener);
var
  NewSock, Flags, N: LongInt;
  Peer: TSockAddrBuf;
  PeerLen: TSockLen;
begin
  PeerLen := SizeOf(Peer);
  NewSock := fpaccept(Listener.Sock, @Peer[0], @PeerLen);
  if NewSock < 0 then Exit;
  if Length(TCPClients) >= MAX_TCP_CLIENTS then
  begin
    FpClose(NewSock);
    Exit;
  end;
  Flags := fpfcntl(NewSock, F_GETFL, 0);
  if (Flags < 0) or
     (fpfcntl(NewSock, F_SETFL, Flags or O_NONBLOCK) < 0) then
  begin
    FpClose(NewSock);
    Exit;
  end;
  {$ifdef freebsd}
  Flags := 1;
  fpsetsockopt(NewSock, SOL_SOCKET, RN_SO_NOSIGPIPE, @Flags, SizeOf(Flags));
  {$endif}
  N := Length(TCPClients);
  SetLength(TCPClients, N + 1);
  TCPClients[N].Sock := NewSock;
  SetLength(TCPClients[N].Input, 0);
  SetLength(TCPClients[N].Output, 0);
  TCPClients[N].Sent := 0;
  TCPClients[N].LastActive := Now;
  TCPClients[N].Desc := Listener.AddrText + ':' + IntToStr(Listener.Port);
end;

procedure RemoveClosedClients;
var
  I, J: Integer;
begin
  for I := High(TCPClients) downto 0 do
    if TCPClients[I].Sock < 0 then
    begin
      for J := I to High(TCPClients) - 1 do
        TCPClients[J] := TCPClients[J + 1];
      SetLength(TCPClients, Length(TCPClients) - 1);
    end;
end;

procedure MainLoop;
var
  Readfds, Writefds: TFDSet;
  MaxFD, R, I: LongInt;
  TV: TTimeVal;
  NowValue: TDateTime;
begin
  while True do
  begin
    fpFD_ZERO(Readfds);
    fpFD_ZERO(Writefds);
    MaxFD := -1;

    for I := 0 to High(Listeners) do
    begin
      fpFD_SET(Listeners[I].Sock, Readfds);
      if Listeners[I].Sock > MaxFD then
        MaxFD := Listeners[I].Sock;
    end;
    for I := 0 to High(TCPClients) do
      if TCPClients[I].Sock >= 0 then
      begin
        fpFD_SET(TCPClients[I].Sock, Readfds);
        if TCPClients[I].Sent < Length(TCPClients[I].Output) then
          fpFD_SET(TCPClients[I].Sock, Writefds);
        if TCPClients[I].Sock > MaxFD then
          MaxFD := TCPClients[I].Sock;
      end;

    TV.tv_sec := 1;
    TV.tv_usec := 0;
    R := fpselect(MaxFD + 1, @Readfds, @Writefds, nil, @TV);
    if R > 0 then
    begin
      for I := 0 to High(Listeners) do
        if fpFD_ISSET(Listeners[I].Sock, Readfds) <> 0 then
        begin
          if Listeners[I].Transport = trTCP then
            HandleTCPAccept(Listeners[I])
          else
            HandleOneUDP(Listeners[I].Sock,
              Listeners[I].AddrText + ':' + IntToStr(Listeners[I].Port));
        end;

      for I := 0 to High(TCPClients) do
        if TCPClients[I].Sock >= 0 then
        begin
          if fpFD_ISSET(TCPClients[I].Sock, Readfds) <> 0 then
            HandleTCPRead(I);
          if (TCPClients[I].Sock >= 0) and
             (TCPClients[I].Sent < Length(TCPClients[I].Output)) and
             (fpFD_ISSET(TCPClients[I].Sock, Writefds) <> 0) then
            HandleTCPWrite(I);
        end;
    end;

    NowValue := Now;
    for I := 0 to High(TCPClients) do
      if (TCPClients[I].Sock >= 0) and
         ((NowValue - TCPClients[I].LastActive) * 86400 > TCP_IDLE_SECONDS) then
        CloseTCPClient(I);
    RemoveClosedClients;
  end;
end;

procedure PrintStartup;
var
  I: Integer;
begin
  for I := 0 to High(Listeners) do
    if Listeners[I].Kind = skIPv6 then
      LogLine('Listening on ' + TransportText(Listeners[I].Transport) +
        ' [' + Listeners[I].AddrText + ']:' + IntToStr(Listeners[I].Port))
    else
      LogLine('Listening on ' + TransportText(Listeners[I].Transport) +
        ' ' + Listeners[I].AddrText + ':' + IntToStr(Listeners[I].Port));

  if Length(Upstreams) > 0 then
  begin
    LogLine('Forwarding non-.v6.alt and non-ip6.arpa queries to:');
    for I := 0 to High(Upstreams) do
      if Upstreams[I].Kind = skIPv6 then
        LogLine('  [' + Upstreams[I].Host + ']:' + IntToStr(Upstreams[I].Port))
      else
        LogLine('  ' + Upstreams[I].Host + ':' + IntToStr(Upstreams[I].Port));
  end
  else
    LogLine('No upstreams configured; non-local queries will get SERVFAIL.');
end;

procedure ParseConfigMode(StartIndex: Integer; const ConfigFile: AnsiString);
var
  I: Integer;
  Arg: string;
  CliBind4Cleared, CliBind6Cleared: Boolean;
begin
  LoadConfig(ConfigFile);
  CliBind4Cleared := False;
  CliBind6Cleared := False;
  for I := StartIndex to ParamCount do
  begin
    Arg := ParamStr(I);
    if Arg = '--listen-all' then
    begin
      SetListenAll;
      CliBind4Cleared := False;
      CliBind6Cleared := False;
    end
    else if Copy(Arg, 1, 8) = '--bind4=' then
    begin
      if not CliBind4Cleared then
      begin
        SetLength(Bind4List, 0);
        CliBind4Cleared := True;
      end;
      AddString(Bind4List, Copy(Arg, 9, MaxInt));
    end
    else if Copy(Arg, 1, 8) = '--bind6=' then
    begin
      if not CliBind6Cleared then
      begin
        SetLength(Bind6List, 0);
        CliBind6Cleared := True;
      end;
      AddString(Bind6List, Copy(Arg, 9, MaxInt));
    end
    else if Copy(Arg, 1, 11) = '--log-file=' then
      LogFilePath := Copy(Arg, 12, MaxInt)
    else if Arg = '--log-queries' then
      LogQueries := True
    else if Arg = '--no-log-queries' then
      LogQueries := False
    else
    begin
      LogLine('Unknown option in config mode: ' + Arg, True);
      Halt(1);
    end;
  end;
end;

procedure ParseCommandMode;
var
  I: Integer;
  Arg: string;
  TmpPort: Word;
  CliBind4Cleared, CliBind6Cleared: Boolean;
begin
  if not ParsePort(ParamStr(1), TmpPort) then
  begin
    LogLine('First argument must be a port number, or use -c.', True);
    Usage;
    Halt(1);
  end;
  ListenPort := TmpPort;
  SetListenLocal;
  CliBind4Cleared := False;
  CliBind6Cleared := False;

  for I := 2 to ParamCount do
  begin
    Arg := ParamStr(I);
    if Arg = '--listen-all' then
    begin
      SetListenAll;
      CliBind4Cleared := False;
      CliBind6Cleared := False;
    end
    else if Copy(Arg, 1, 8) = '--bind4=' then
    begin
      if not CliBind4Cleared then
      begin
        SetLength(Bind4List, 0);
        CliBind4Cleared := True;
      end;
      AddString(Bind4List, Copy(Arg, 9, MaxInt));
    end
    else if Copy(Arg, 1, 8) = '--bind6=' then
    begin
      if not CliBind6Cleared then
      begin
        SetLength(Bind6List, 0);
        CliBind6Cleared := True;
      end;
      AddString(Bind6List, Copy(Arg, 9, MaxInt));
    end
    else if Copy(Arg, 1, 11) = '--log-file=' then
      LogFilePath := Copy(Arg, 12, MaxInt)
    else if Arg = '--log-queries' then
      LogQueries := True
    else if Arg = '--no-log-queries' then
      LogQueries := False
    else
      AddUpstream(Arg);
  end;

  if Length(Upstreams) = 0 then
  begin
    LogLine('Command-line mode requires at least one upstream server.', True);
    Halt(1);
  end;
end;

var
  ConfigFile: AnsiString;
  NextIndex: Integer;
begin
  SetLength(Upstreams, 0);
  SetLength(Listeners, 0);
  SetListenLocal;

  if ParamCount = 0 then
  begin
    Usage;
    Halt(1);
  end;

  if (ParamStr(1) = '-h') or (ParamStr(1) = '--help') then
  begin
    Usage;
    Halt(0);
  end;

  if ParamStr(1) = '-c' then
  begin
    if (ParamCount >= 2) and (Copy(ParamStr(2), 1, 2) <> '--') then
    begin
      ConfigFile := ParamStr(2);
      NextIndex := 3;
    end
    else
    begin
      ConfigFile := DEFAULT_CONFIG_FILE;
      NextIndex := 2;
    end;
    ParseConfigMode(NextIndex, ConfigFile);
  end
  else
    ParseCommandMode;

  SetupListeners;
  PrintStartup;
  MainLoop;
end.
