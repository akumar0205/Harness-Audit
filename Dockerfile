FROM python:3.12-slim
WORKDIR /app
COPY audit.py rules.py dashboard.html ./
COPY fleet ./fleet
ENV PYTHONDONTWRITEBYTECODE=1
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["python", "audit.py", "serve", "--bind", "0.0.0.0"]
CMD ["--report", "/report/index.html"]
