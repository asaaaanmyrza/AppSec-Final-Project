FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod main.go metrics.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/shopapi . && mkdir -p /out/logs

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/shopapi /shopapi
# Каталог для журнала, который читает Promtail (владелец nonroot, чтобы volume был доступен на запись)
COPY --from=build --chown=65532:65532 /out/logs /logs
USER nonroot:nonroot
EXPOSE 8000
ENTRYPOINT ["/shopapi"]
