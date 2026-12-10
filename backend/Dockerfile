FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/shopapi .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/shopapi /shopapi
USER nonroot:nonroot
EXPOSE 8000
ENTRYPOINT ["/shopapi"]
