# PKI Control Center

## Project Overview

PKI Control Center is a 3-level Public Key Infrastructure lab that manages a Root CA, an Intermediate CA, and leaf certificates for server and client use cases. The project uses OpenSSL for all certificate lifecycle operations and a Flask web application for day-to-day management.

The architecture is:

- Root CA: long-lived trust anchor, self-signed, used only to sign the Intermediate CA.
- Intermediate CA: operational signing authority, used to sign leaf certificates and issue CRLs.
- Leaf certificates: short-lived server/client certificates issued by the Intermediate CA.

## Folder Structure

```text
PKI/
├── rootCA/
│   ├── certs/
│   ├── crl/
│   ├── csr/
│   ├── newcerts/
│   ├── private/
│   ├── index.txt
│   ├── index.txt.attr
│   ├── serial
│   ├── crlnumber
│   └── openssl_root.cnf
├── intermediateCA/
│   ├── certs/
│   ├── crl/
│   ├── csr/
│   ├── newcerts/
│   ├── private/
│   ├── index.txt
│   ├── index.txt.attr
│   ├── serial
│   ├── crlnumber
│   └── openssl_intermediate.cnf
├── leaf/
├── flask/
│   ├── app.py
│   ├── pki_paths.py
│   ├── pki_service.py
│   ├── routes.py
│   ├── storage.py
│   ├── data/
│   ├── static/
│   ├── templates/
│   └── uploads/
└── docs/
```

## Installation

1. Open a terminal in the `PKI` root folder.
2. Activate the existing virtual environment.
3. Install the Python dependencies:

```powershell
pip install -r requirements.txt
```

## Activate the Virtual Environment

If the environment is not already active, use:

```powershell
.\myenv\Scripts\Activate.ps1
```

## Run the Flask App

From the `PKI` root folder:

```powershell
python flask\app.py
```

Then open:

```text
http://127.0.0.1:5000
```

## OpenSSL Commands Used

### Root CA

Generate the root key and self-signed certificate:

```powershell
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out rootCA\private\root.key.pem
openssl req -config rootCA\openssl_root.cnf -key rootCA\private\root.key.pem -new -x509 -sha256 -days 3650 -extensions v3_ca -out rootCA\certs\root.cert.pem
```

### Intermediate CA

Generate the intermediate key and CSR, then sign it with the Root CA:

```powershell
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out intermediateCA\private\intermediate.key.pem
openssl req -config intermediateCA\openssl_intermediate.cnf -new -sha256 -key intermediateCA\private\intermediate.key.pem -out intermediateCA\csr\intermediate.csr.pem
openssl ca -batch -config rootCA\openssl_root.cnf -extensions v3_intermediate_ca -days 1825 -in intermediateCA\csr\intermediate.csr.pem -out intermediateCA\certs\intermediate.cert.pem
```

### Leaf Certificates

Generate server or client leaf certificates:

```powershell
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out leaf\server.key.pem
openssl req -new -sha256 -key leaf\server.key.pem -out leaf\server.csr.pem -subj "/C=US/ST=Lab/L=PKI Lab/O=PKI/OU=Leaf/CN=server.example.local"
openssl ca -batch -config intermediateCA\openssl_intermediate.cnf -extensions server_cert -days 365 -in leaf\server.csr.pem -out leaf\server.cert.pem
```

### Revocation and CRL

Revoke a leaf certificate and regenerate the CRL:

```powershell
openssl ca -config intermediateCA\openssl_intermediate.cnf -revoke leaf\server.cert.pem
openssl ca -config intermediateCA\openssl_intermediate.cnf -gencrl -out intermediateCA\crl\intermediate.crl.pem
```

## Verification

The application keeps a chain bundle in `intermediateCA/certs/ca-chain.cert.pem`. A valid chain can be checked with:

```powershell
openssl verify -CAfile intermediateCA\certs\ca-chain.cert.pem leaf\server.cert.pem
```

To include revocation checking:

```powershell
openssl verify -CAfile intermediateCA\certs\ca-chain.cert.pem -crl_check -CRLfile intermediateCA\crl\intermediate.crl.pem leaf\server.cert.pem
```

## Web Interface

The Flask web application provides an intuitive interface for managing the entire PKI lifecycle:

- **Dashboard**: Real-time PKI status and system overview
- **Root CA Management**: Generate and view the self-signed root certificate
- **Intermediate CA Management**: Create and sign the intermediate certificate authority
- **CSR Processing**: Generate certificate signing requests and manage their status
- **Certificate Inventory**: Browse, download, and inspect all issued certificates
- **Certificate Revocation**: Revoke certificates and manage revocation lists
- **CRL Management**: Generate and distribute certificate revocation lists
- **Chain Verification**: Validate certificate chains and verify signatures

### Dashboard

![Dashboard UI](Screenshots/DASHBOARD%20UI.png)

### System Information

![OpenSSL Version](Screenshots/OPENSSL%20VERSION.png)

### Root CA Certificate

![Root CA](Screenshots/ROOT%20CA.png)

### Root CA Certificate Details

![Root CA Certificate](Screenshots/ROOT%20CA.png)

### Intermediate CA Certificate

![Intermediate CA Certificate](Screenshots/INTERMEDIATE%20CA%20CERTIFICATE.png)

### CSR Generation Interface

![CSR UI](Screenshots/CSR%20UI.png)

### CSR Verification

![CSR Check](Screenshots/CSR%20CHECK.png)

### Certificate Inventory

![Certificates UI](Screenshots/CERTIFICATES%20UI.png)

### Leaf Certificates

![Leaf Certificate Server](<Screenshots/LEAF%20CERTIFICATE%20(SERVER).png>)

![Leaf Certificate Client](<Screenshots/LEAF%20CERTIFICATE%20(CLIENT).png>)

### Certificate Verification

![Verify UI](Screenshots/VERIFY%20UI.png)

![Verify Chain](Screenshots/VERIFY%20CHAIN.png)

### Certificate Revocation

![Revoke Test](Screenshots/REVOKE%20TEST.png)

### Certificate Revocation List (CRL)

![CRL Revoked Certificates](<Screenshots/CRL%20(REVOKED%20CERTIFICATES%20LIST).png>)

## Troubleshooting

**Missing database files:** Ensure `index.txt`, `serial`, and `crlnumber` files exist in both CA folders.

**Verification failures:** Confirm the chain bundle contains both the Root CA and Intermediate CA certificates.

**Revoked certificates still verify:** Regenerate the CRL and rerun verification with CRL checking enabled.

**Private key permissions on Windows:** Use NTFS ACLs for stronger private-key protection; file permission calls provide basic approximation.

**Port already in use:** If port 5000 is occupied, modify the `app.py` Flask configuration to use a different port.

**Certificate chain issues:** Verify that the CA certificates are in the correct order and that all extensions are properly configured in the OpenSSL config files.
