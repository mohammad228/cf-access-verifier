FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -o /out/cf-access-verifier .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cf-access-verifier /cf-access-verifier
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/cf-access-verifier"]
