FROM busybox:1.36
ARG VERSION=A
RUN mkdir -p /www && echo "app versao ${VERSION}" > /www/index.html
EXPOSE 8080
CMD ["httpd", "-f", "-p", "8080", "-h", "/www"]
