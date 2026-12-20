FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc

# APP_MODE selects the requirements file: vulnerable pins outdated requests
# (A03 demo); secure installs the patched dependency set.
ARG APP_MODE=vulnerable

WORKDIR /app

COPY requirements.txt requirements-secure.txt ./
RUN if [ "$APP_MODE" = "secure" ]; then \
      pip install --no-cache-dir -r requirements-secure.txt; \
    else \
      pip install --no-cache-dir -r requirements.txt; \
    fi

COPY *.py ./
COPY routes ./routes

EXPOSE 8000

CMD ["python", "app.py"]
