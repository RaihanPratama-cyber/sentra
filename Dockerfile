FROM python:3.12-slim
WORKDIR /app
COPY src/ ./src/
COPY evaluate.py .
EXPOSE 8000
ENV PORT=8000
CMD ["python", "-m", "src.sentra.app"]
