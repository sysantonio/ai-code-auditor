# Only used to build the synthetic CI tool image, not arbitrary project images.
FROM python:3.12-slim
RUN python -m pip install --no-cache-dir --only-binary=:all: ruff==0.11.13 semgrep==1.189.0
