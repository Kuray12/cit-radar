FROM python:3.12.16-slim-bookworm AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
RUN python -m venv /venv
COPY requirements.txt .
RUN /venv/bin/pip install -r requirements.txt && /venv/bin/pip uninstall -y pip
# CVE-2026-137940: Pillow up to 13.0.0 can crash in ImageMath, and no fixed release exists yet. Nothing here uses that
# module, so it is left out. Remove these lines after an update to a fixed Pillow.
RUN cd /venv/lib/python3.12/site-packages/PIL && rm ImageMath.py _imagingmath.*.so

FROM python:3.12.16-slim-bookworm
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && pip uninstall -y pip && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app
ENV PYTHONPATH=/srv PATH=/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MPLCONFIGDIR=/tmp/matplotlib HOME=/tmp
WORKDIR /srv
COPY --from=build /venv /venv
COPY alembic.ini ./
COPY alembic alembic
COPY app app
USER 10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header", "--no-access-log"]
