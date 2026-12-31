# The Joust's sensor for the lab: Falco, pinned by tag and by the digest of its manifest list, so one pin
# covers linux/amd64 and linux/arm64. Dependabot proposes base updates (.github/dependabot.yml); a new base also needs
# its row in catalog/sensors.yaml, which scripts/check_repo.py (check_sensors) holds to this line.
FROM falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e

# Falco reads only the config and the rule file copied in below. The image's own rules, its config.d (which loads the
# container plugin) and its plugins go, and falcoctl with them, so nothing loads a plugin or fetches a rule. The alert
# file's folder is made here, private to root, in the container's writable layer.
RUN rm -rf /etc/falco/config.d /etc/falco/rules.d /etc/falco/falco_rules.yaml /etc/falco/falco_rules.local.yaml \
        /usr/share/falco/plugins /usr/bin/falcoctl /etc/falcoctl \
    && mkdir -p /var/lib/knight && chmod 0700 /var/lib/knight

COPY --chmod=0444 falco.yaml /etc/falco/falco.yaml
COPY --chmod=0444 knight_lab_rules.yaml /etc/falco/knight_lab_rules.yaml

CMD ["/usr/bin/falco", "-c", "/etc/falco/falco.yaml"]
