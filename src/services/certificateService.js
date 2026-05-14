const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");
const { CERT_DIR } = require("../config/appConfig");

function ensureCert() {
  const key = path.join(CERT_DIR, "localhost-key.pem");
  const cert = path.join(CERT_DIR, "localhost-cert.pem");
  const pfx = path.join(CERT_DIR, "localhost.pfx");
  const passphrase = "local-vault-demo";
  if (fs.existsSync(key) && fs.existsSync(cert)) return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  if (fs.existsSync(pfx)) return { pfx: fs.readFileSync(pfx), passphrase };
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "365", "-subj", "/CN=localhost"], { stdio: "ignore" });
    return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  } catch {
    const script = `
      $ErrorActionPreference = 'Stop'
      $password = ConvertTo-SecureString '${passphrase}' -AsPlainText -Force
      $certObj = New-SelfSignedCertificate -DnsName 'localhost','127.0.0.1' -CertStoreLocation 'Cert:\\CurrentUser\\My' -FriendlyName 'Secure Vault Local Demo' -NotAfter (Get-Date).AddYears(1)
      Export-PfxCertificate -Cert $certObj -FilePath '${pfx.replace(/\\/g, "\\\\")}' -Password $password | Out-Null
      Remove-Item -LiteralPath ('Cert:\\CurrentUser\\My\\' + $certObj.Thumbprint) -Force
    `;
    execFileSync("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], { stdio: "ignore" });
    return { pfx: fs.readFileSync(pfx), passphrase };
  }
}

module.exports = { ensureCert };
