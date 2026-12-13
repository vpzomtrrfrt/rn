FROM alpine:edge AS builder
RUN apk add --no-cache make binutils
RUN apk add --no-cache -X http://dl-cdn.alpinelinux.org/alpine/edge/testing fpc

WORKDIR /usr/src/rn
COPY . .

RUN make

FROM alpine:3.25
COPY --from=builder /usr/src/rn/rn /usr/bin/
CMD ["/usr/bin/rn"]
