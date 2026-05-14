# Wireshark MITM Demonstration

This project starts two endpoints and includes a dedicated demo page:

- Secure app: `https://localhost:3443`
- HTTP demo endpoint: `http://localhost:3080`
- HTTP MITM page: `http://localhost:3080/mitm.html`
- HTTPS MITM page: `https://localhost:3443/mitm.html`

On Windows, make sure Wireshark captures on:

```text
Adapter for loopback traffic capture
```

If you capture on Wi-Fi or Ethernet, localhost traffic usually will not appear.

## HTTP capture

1. Open Wireshark and capture on the loopback adapter.
2. Use this display filter:

```text
tcp.port == 3080
```

3. Open `http://localhost:3080/mitm.html`.
4. Click `Send demo login`.
5. In Wireshark, use one of these filters:

```text
tcp.port == 3080
```

or:

```text
http
```

6. Click the POST request to `/api/mitm-demo/login`.
7. Expand:

```text
Hypertext Transfer Protocol
```

8. The JSON body contains readable values such as:

```json
{"email":"student@example.com","password":"PlainText@123"}
```

## HTTPS capture

1. Keep Wireshark capturing and switch the filter to:

```text
tcp.port == 3443
```

2. Open `https://localhost:3443/mitm.html`.
3. Accept the self-signed certificate warning for the local demo.
4. Click `Send demo login` again.
5. Use this filter:

```text
tcp.port == 3443
```

6. You should see TLS packets. The credentials are not readable because HTTPS encrypts the HTTP request body.

Useful filter:

```text
tls
```

## Explanation

HTTP sends application data without encryption, so anyone who can capture the traffic can read sensitive values such as passwords and JWTs. HTTPS wraps HTTP inside TLS. TLS provides encryption, integrity protection, and server authentication, so captured packets show encrypted TLS records instead of readable form fields.
