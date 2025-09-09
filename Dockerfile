# Build
FROM golang:1.22 AS build
WORKDIR /src

COPY go.mod ./
COPY main.go ./

RUN go mod tidy


COPY . .
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64
RUN go build -o /out/domain-whois-exporter main.go

# Runtime (mínimo e sem root)
FROM gcr.io/distroless/static:nonroot
USER nonroot:nonroot
WORKDIR /
COPY --from=build /out/domain-whois-exporter /domain-whois-exporter
EXPOSE 9222
ENTRYPOINT ["/domain-whois-exporter"]
