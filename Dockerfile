# Image d'OpenSuite-rs : proxy sur 8080, interface sur 8090.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd -m -u 10001 suite
COPY --from=build /src/target/release/opensuite /usr/local/bin/opensuite
USER suite
ENV OPENSUITE_DATA=/data
VOLUME /data
EXPOSE 8080 8090
# Dans le conteneur l'interface écoute sur 0.0.0.0 : publiez-la uniquement sur la
# boucle locale de l'hôte (-p 127.0.0.1:8090:8090). Le jeton reste exigé.
ENTRYPOINT ["opensuite", "run", "--proxy", "0.0.0.0:8080", "--ui", "0.0.0.0:8090", "--allow-remote-ui"]
