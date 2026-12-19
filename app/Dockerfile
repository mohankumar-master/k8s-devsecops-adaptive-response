# Application image: the order service on a selectable Ubuntu/Flask base (BASE is chosen by the variant).
ARG BASE=abg/noble-patched-flask:clean
FROM ${BASE}
COPY shop.py /srv/shop.py
WORKDIR /srv
EXPOSE 8080 9090
CMD ["gunicorn","--chdir","/srv","-w","1","--threads","16","--backlog","128","-b","0.0.0.0:8080","-b","0.0.0.0:9090","shop:app"]
