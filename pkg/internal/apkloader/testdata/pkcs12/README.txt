These DER-encoded PKCS#12 files contain disposable test keys. All use the
password fixture-password.

OpenSSL 3.6.3 exported the same self-signed test identity with its default
settings (modern.der), -legacy (legacy-rc2.der), -keypbe PBE-SHA1-3DES
-certpbe PBE-SHA1-3DES -macalg sha1 (legacy-3des.der), and
-pbmac1_pbkdf2 (pbmac1.der).

OpenJDK 17 keytool generated java17.der using -genkeypair -storetype PKCS12
-alias fixture -dname "CN=Java Interop" -keyalg RSA -keysize 2048.
