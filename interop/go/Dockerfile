FROM golang:latest AS build
WORKDIR /src
COPY main.go .
RUN go mod init interop && CGO_ENABLED=0 go build -o /interop .

FROM debian:stable-slim
COPY --from=build /interop /usr/local/bin/interop
ENTRYPOINT ["interop"]
