# Generate private key

openssl genrsa -out server.key 2048

# Create CSR using config

openssl req -new -key server.key -out server.csr \
 -config ../../ca/server-openssl.cnf

# Sign server cert with CA

openssl x509 -req -in server.csr -CA ../../ca/ca.crt -CAkey ../../ca/ca.key \
 -CAcreateserial -out server.crt -days 365 -sha256 \
 -extfile ../../ca/server-openssl.cnf -extensions req_ext
