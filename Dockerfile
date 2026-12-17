# Python 3.8 permite instalar as dependencias antigas (vulneraveis) de fato.
FROM python:3.8-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 7003
CMD ["python", "app.py"]
