# secrets/

Put the Graph mail certificate here as `graph.pem`: the private key (unencrypted) and the
certificate, in one PEM file. Compose mounts it read-only into the web container at
`/run/secrets/graph_cert`. Nothing else in this folder is tracked by git or copied into the image.

Make it readable by the container's user (uid 10001) and nobody else:

```sh
sudo chown 10001:10001 secrets/graph.pem
sudo chmod 400 secrets/graph.pem
```

SETUP.md section 4 covers creating the certificate and uploading its public half to Entra.
