# Go to backend-2

cd ../../backend-2/certs

# Generate private key

openssl genrsa -out client.key 2048

# Create CSR using config

openssl req -new -key client.key -out client.csr \
 -config ../../ca/client-openssl.cnf

# Sign with CA

openssl x509 -req -in client.csr -CA ../../ca/ca.crt -CAkey ../../ca/ca.key \
 -CAcreateserial -out client.crt -days 365 -sha256 \
 -extfile ../../ca/client-openssl.cnf -extensions req_ext
