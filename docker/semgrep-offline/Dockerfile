# DevLens AI — Semgrep with its rules already inside it.
#
# Semgrep normally fetches rule packs from semgrep.dev the moment it starts. That is a network
# call, and the container that reads pull request code is not allowed one — so the rules are
# baked in here instead, at build time, on the host, where network access is nobody's risk.
#
# The result is an image that scans with --network none and never phones anywhere.
#
#   Build (needs network, run it once):
#     docker build -t devlens/semgrep-offline:1 docker/semgrep-offline
#
#   Refresh the rules later by rebuilding with --no-cache.
#
# The -nonroot variant already runs as uid 1000, which is the user the sandbox passes anyway.
# Pinned to an exact version rather than :latest — this image reads a stranger's code, so what
# is inside it should change when someone decides it changes, not overnight.
#
# Rule packs baked in:
#   p/java     Java security rules, largely derived from FindSecBugs
#   p/secrets  hard-coded credentials of every common shape
FROM semgrep/semgrep:1.173.0-nonroot

USER root

# One layer, so a failed download cannot leave a half-populated rule directory behind.
RUN mkdir -p /devlens-rules \
 && curl -fsS --retry 3 --max-time 120 -o /devlens-rules/java.yaml     https://semgrep.dev/c/p/java \
 && curl -fsS --retry 3 --max-time 120 -o /devlens-rules/secrets.yaml  https://semgrep.dev/c/p/secrets \
 && grep -q "rules:" /devlens-rules/java.yaml \
 && grep -q "rules:" /devlens-rules/secrets.yaml \
 && chmod -R a+rX /devlens-rules

# Semgrep insists on a writable home for its settings and log file, and under --read-only there
# is exactly one writable place: the tmpfs at /tmp. Setting HOME here, in the image, is what
# avoids having to pass an environment variable into the sandbox at run time — which is a thing
# this project does not do, and a thing SandboxSpec has no way to express on purpose.
ENV HOME=/tmp
ENV SEMGREP_SETTINGS_FILE=/tmp/semgrep-settings.yml

# Runs as an ordinary user. The sandbox passes --user 1000:1000 as well; this is belt and braces
# for anyone who runs the image by hand.
USER 1000
