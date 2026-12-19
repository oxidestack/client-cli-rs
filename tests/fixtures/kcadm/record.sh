# Runs inside quay.io/keycloak/keycloak:26.5.3 sharing the oracle's network namespace (server at localhost:8080).
K=/opt/keycloak/bin/kcadm.sh
S=http://localhost:8080
cd /tmp
sec() { echo "@@ $1"; }
run() { name=$1; shift; sec "$name.cmd"; echo "$*"; "$@" >/tmp/o 2>/tmp/e; c=$?; sec "$name.exit"; echo $c; sec "$name.stdout"; cat /tmp/o; sec "$name.stderr"; cat /tmp/e; }
dump() { sec "$1.file"; cat "$2"; echo; }
b64() { sec "$1.b64"; base64 -w0 "$2"; echo; }

$K config credentials --server $S --realm master --user admin --password admin --config /tmp/admin.config >/dev/null 2>&1
A="--config /tmp/admin.config"
# Keystores for signed JWT: PKCS12 and JKS, the same key.
keytool -genkeypair -alias jwt1121 -keyalg RSA -keysize 2048 -validity 3650 -storetype PKCS12 -keystore /tmp/jwt1121.p12 \
  -storepass storepass1121 -dname CN=jwt1121 >/dev/null 2>&1
keytool -importkeystore -srckeystore /tmp/jwt1121.p12 -srcstoretype PKCS12 -srcstorepass storepass1121 \
  -destkeystore /tmp/jwt1121.jks -deststoretype JKS -deststorepass storepass1121 -destkeypass keypass1121 >/dev/null 2>&1
CERT=$(keytool -exportcert -rfc -alias jwt1121 -keystore /tmp/jwt1121.p12 -storepass storepass1121 2>/dev/null | grep -v CERTIFICATE | tr -d '\n')
$K create clients $A -s clientId=svc1121 -s publicClient=false -s serviceAccountsEnabled=true -s secret=svcsecret1121 >/dev/null 2>&1
$K create clients $A -s clientId=jwt1121 -s publicClient=false -s serviceAccountsEnabled=true -s clientAuthenticatorType=client-jwt \
  -s "attributes.\"jwt.credential.certificate\"=$CERT" >/dev/null 2>&1
$K create users $A -s username=limited1121 -s enabled=true -s firstName=L -s lastName=L -s email=l@example.org >/dev/null 2>&1
$K set-password $A --username limited1121 --new-password limited1121 >/dev/null 2>&1
b64 keystore-p12 /tmp/jwt1121.p12
b64 keystore-jks /tmp/jwt1121.jks

run login-password $K config credentials --server $S --realm master --user admin --password admin --config /tmp/p.config
dump login-password /tmp/p.config
run login-secret $K config credentials --server $S --realm master --client svc1121 --secret svcsecret1121 --config /tmp/c.config
dump login-secret /tmp/c.config
run login-jwt $K config credentials --server $S --realm master --client jwt1121 --keystore /tmp/jwt1121.p12 --storepass storepass1121 --config /tmp/j.config
dump login-jwt /tmp/j.config
run login-jwt-jks $K config credentials --server $S --realm master --client jwt1121 --keystore /tmp/jwt1121.jks --storepass storepass1121 --keypass keypass1121 --alias jwt1121 --config /tmp/jj.config
dump login-jwt-jks /tmp/jj.config

# Refresh: the access token made to look expired (expiresAt 0); a request refreshes it.
for k in p c j; do
  sed 's/"expiresAt" : [0-9]*/"expiresAt" : 0/' /tmp/$k.config > /tmp/r$k.config
  dump refresh-$k-before /tmp/r$k.config
  run refresh-$k $K get realms/master --fields realm --config /tmp/r$k.config
  dump refresh-$k-after /tmp/r$k.config
done
# Session expired: refreshExpiresAt in the past.
sed -e 's/"expiresAt" : [0-9]*/"expiresAt" : 0/' -e 's/"refreshExpiresAt" : [0-9]*/"refreshExpiresAt" : 0/' /tmp/p.config > /tmp/x.config
run session-expired $K get realms/master --fields realm --config /tmp/x.config

# Error texts.
run login-bad-password $K config credentials --server $S --realm master --user admin --password wrong --config /tmp/e1.config
run login-bad-secret $K config credentials --server $S --realm master --client svc1121 --secret wrong --config /tmp/e2.config
run login-bad-realm $K config credentials --server $S --realm nosuch1121 --user admin --password admin --config /tmp/e3.config
run get-401 $K get realms --no-config --server $S --realm master --token bogus
$K config credentials --server $S --realm master --user limited1121 --password limited1121 --config /tmp/l.config >/dev/null 2>&1
run get-403 $K get users --config /tmp/l.config
run get-404 $K get realms/nosuch1121 $A
run get-404-sub $K get clients/nosuch1121 $A
run refresh-failed sh -c "sed -e 's/\"expiresAt\" : [0-9]*/\"expiresAt\" : 0/' -e 's/\"refreshToken\" : \"[^\"]*\"/\"refreshToken\" : \"bogus\"/' /tmp/p.config > /tmp/y.config; $K get realms/master --fields realm --config /tmp/y.config"
# Neither a user, a secret nor a keystore: server and realm only.
run login-server-realm $K config credentials --server $S --realm master --config /tmp/s.config
dump login-server-realm /tmp/s.config
echo "@@ end"
