FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir PyNaCl==1.5.0
COPY serve.py /app/serve.py
COPY . /app/site
EXPOSE 8080
CMD ["python3", "/app/serve.py"]
