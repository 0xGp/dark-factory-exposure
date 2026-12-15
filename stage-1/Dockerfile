FROM python:3.12-alpine
WORKDIR /app
COPY app.py /app/app.py
ENV PORT=8080
ENV DATA_PATH=/data/state.json
RUN mkdir -p /data
EXPOSE 8080
CMD ["python", "-u", "/app/app.py"]
