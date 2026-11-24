# The sftpit image: a static binary on a distroless base, which has no shell
# and has a writable /tmp for the temporary workspace. It runs as root, as
# the atmoz/sftp image does, so that it can write to folders mounted in /home
# and give what each user creates there to their uid and gid.
FROM golang:1.26-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
# The repository's .git comes too, so the build records the same version as
# make build does.
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/sftpit ./cmd/sftpit

FROM gcr.io/distroless/static-debian13:latest
COPY --from=build /out/sftpit /usr/local/bin/sftpit
EXPOSE 22 8122
# A command then holds only flags and users, which are appended to serve.
ENTRYPOINT ["/usr/local/bin/sftpit", "serve", "--profile", "container"]
