FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    KOVO_ALLOW_LOCAL_LAB=1

WORKDIR /srv/medvault

COPY app/ /srv/medvault/app/
COPY harness/ /srv/medvault/harness/

RUN addgroup --system medvault && adduser --system --ingroup medvault medvault \
    && mkdir -p /var/lib/medvault \
    && chown -R medvault:medvault /srv/medvault /var/lib/medvault

USER medvault

VOLUME ["/var/lib/medvault"]

ENTRYPOINT ["python3", "-B", "-m", "app.server"]
CMD ["--seed", "42", "--data-dir", "/var/lib/medvault", "--manifest-out", "/var/lib/medvault/manifest.json"]
