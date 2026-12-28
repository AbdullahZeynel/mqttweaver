# One image for all devices; their differences are in the settings mounted into
# the container. Alpine provides the shell for `mqttweaver shell`.
FROM docker.io/library/alpine:3
COPY mqttweaver /usr/local/bin/mqttweaver
ENTRYPOINT ["/usr/local/bin/mqttweaver"]
