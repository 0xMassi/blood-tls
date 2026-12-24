#!/usr/bin/env bash
set -euo pipefail
client=$(realpath "${1:?usage: test_servers.sh CLIENT}")
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
servers=()
options=()
version=-tls1_3
trap 'kill ${servers[@]+"${servers[@]}"} 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$work"
export HOME=$work
echo hello > page
failures=0
port=${FIRST_PORT:-15400}

key() {
  case $2 in
    rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.key" 2>/dev/null ;;
    weak) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out "$1.key" 2>/dev/null ;;
    *) openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$2" -out "$1.key" 2>/dev/null ;;
  esac
}

make() {
  local name=$1 issuer=$2 kind=$3 extensions=$4
  shift 4
  key "$name" "$kind"
  printf '%b' "$extensions" > "$name.ext"
  openssl req -new -key "$name.key" -subj "${subject-/CN=$name}" -out "$name.csr"
  if [ "$issuer" = self ]; then
    openssl x509 -req -in "$name.csr" -key "$name.key" -extfile "$name.ext" -out "$name.pem" "$@" 2>/dev/null
  else
    openssl x509 -req -in "$name.csr" -CA "$issuer.pem" -CAkey "$issuer.key" -extfile "$name.ext" -out "$name.pem" "$@" 2>/dev/null
  fi
}

make_dated() {
  local name=$1 issuer=$2 extensions=$3
  key "$name" P-256
  printf '%b' "$extensions" > "$name.ext"
  openssl req -new -key "$name.key" -subj "/CN=$name" -out "$name.csr"
  : > index.txt
  openssl rand -hex 8 > serial.txt
  printf '[ca]\ndefault_ca=d\n[d]\ndatabase=index.txt\nserial=serial.txt\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n' > ca.conf
  openssl ca -batch -notext -config ca.conf -cert "$issuer.pem" -keyfile "$issuer.key" \
    -in "$name.csr" -extfile "$name.ext" -startdate "$4" -enddate "$5" -out "$name.pem" 2> "$name.log" ||
    { cat "$name.log" >&2; exit 1; }
}

try() {
  local title=$1 wanted=$2 leaf=$3 chain=$4 staple=${5:-} output at=127.0.0.1 extra=()
  port=$((port + 1))
  [ "${host-}" != "[::1]" ] || at=::1
  "$here/free_ports.sh" "$port"
  if [ -n "$chain" ]; then
    cat $chain > "$port.chain"
    extra+=(-cert_chain "$port.chain")
  fi
  [ -z "$staple" ] || extra+=(-status_file "$staple")
  openssl s_server -accept "[$at]:$port" $version -WWW -quiet -key "$leaf.key" -cert "$leaf.pem" \
    -cipher DEFAULT@SECLEVEL=0 ${extra[@]+"${extra[@]}"} ${options[@]+"${options[@]}"} > "$port.log" 2>&1 &
  servers+=($!)
  disown
  until (exec 3<> "/dev/tcp/$at/$port") 2>/dev/null; do
    kill -0 $! 2>/dev/null || { echo "BROKEN   $title: $(head -1 "$port.log")"; failures=$((failures + 1)); return; }
  done
  output=$(SSL_CERT_FILE=root.pem "$client" "https://${host-localhost}:$port/page" 2>&1 || true)
  if [[ $output == *"$wanted"* ]]; then
    echo "ok       $title"
  else
    echo "FAILED   $title: $output"
    failures=$((failures + 1))
  fi
}

ca='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
site='basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n'
make root self rsa "$ca" -days 30
make other self P-256 "$ca" -days 30
make middle root P-384 "$ca" -days 5
make middle_rsa root rsa "$ca" -days 5
make short root P-256 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' -days 5
make below_short short P-256 "$ca" -days 5
make_dated old_middle root "$ca" 20200101000000Z 20210101000000Z
make constrained root P-256 "${ca}nameConstraints=critical,permitted;DNS:example.com\n" -days 30
make fitting root P-256 "${ca}nameConstraints=critical,permitted;DNS:localhost,excluded;IP:0.0.0.0/0.0.0.0\n" -days 5
make below_fitting fitting P-256 "$ca" -days 5
make excluding root P-256 "${ca}nameConstraints=excluded;DNS:localhost\n" -days 5
make below_excluding excluding P-256 "$ca" -days 5
make organised root P-256 "${ca}nameConstraints=critical,permitted;dirName:who\n[who]\nO=nobody\n" -days 5
make unmapped root P-256 "${ca}policyConstraints=critical,inhibitPolicyMapping:0\n" -days 5
make demanding root P-256 "${ca}policyConstraints=requireExplicitPolicy:0\n" -days 5
make p256 middle P-256 "$site" -days 5
make p384 middle_rsa P-384 "$site" -days 5
make rsa middle_rsa rsa "$site" -days 5 -sha512
make direct root P-256 "$site" -days 5
make_dated expired middle "$site" 20200101000000Z 20210101000000Z
make_dated future middle "$site" 20400101000000Z 20410101000000Z
make elsewhere middle P-256 "${site/localhost/example.com}" -days 5
make addressed middle P-256 "${site/DNS:localhost/IP:127.0.0.1}" -days 5
make addressed_else middle P-256 "${site/DNS:localhost/IP:127.0.0.2}" -days 5
make addressed_long middle P-256 "${site/DNS:localhost/IP:::1}" -days 5
make misaddressed middle P-256 "${site/localhost/127.0.0.1}" -days 5
make nameless middle P-256 "${site%subject*}" -days 5
make client_only middle P-256 "${site/serverAuth/clientAuth}" -days 5
make odd middle P-256 "${site}1.2.3.4=critical,ASN1:NULL\n" -days 5
make weak middle weak "$site" -days 5
make sha1 middle P-256 "$site" -days 5 -sha1
make stranger other P-256 "$site" -days 5
make alone self P-256 "$site" -days 5
make from_site p256 P-256 "$site" -days 5
make too_deep below_short P-256 "$site" -days 5
make from_old old_middle P-256 "$site" -days 5
subject=/O=somebody make somebody organised P-256 "$ca" -days 5
make misnamed fitting P-256 "${ca}subjectAltName=DNS:example.com\n" -days 5
make named fitting P-256 "${ca}subjectAltName=DNS:localhost\n" -days 5
subject=/CN=fitting make renewed fitting P-256 "${ca}subjectAltName=DNS:example.com\n" -days 5
for name in misnamed named renewed; do make "from_$name" $name P-256 "$site" -days 5; done
subject=/CN=short make renewed_short short P-256 "$ca" -days 5
make from_renewed_short renewed_short P-256 "$site" -days 5
subject=/ make from_somebody somebody P-256 "$site" -days 5
subject=/ make unnamed organised P-256 "$site" -days 5
for name in constrained below_fitting below_excluding organised unmapped demanding; do make "from_$name" $name P-256 "$site" -days 5; done

try "P-256 site" ,200 p256 middle.pem
try "P-384 site" ,200 p384 middle_rsa.pem
try "RSA site, SHA-512" ,200 rsa middle_rsa.pem
try "signed by the root" ,200 direct ""
for cipher in AES_128_GCM_SHA256 AES_256_GCM_SHA384 CHACHA20_POLY1305_SHA256; do
  for group in X25519 P-256; do
    options=(-ciphersuites "TLS_$cipher" -groups "$group")
    try "$cipher with $group" ,200 p256 middle.pem
  done
done
options=(-groups P-384)
try "key only on P-384" ,200 p256 middle.pem
options=(-groups P-521)
try "key the client cannot make" ",000" p256 middle.pem
options=(-verify 1)
try "request for a certificate" ,200 p256 middle.pem
options=(-Verify 1)
try "demand for a certificate" "server sent alert 116" p256 middle.pem

version=-tls1_2
for group in X25519 P-256 P-384; do
  for cipher in AES128-GCM-SHA256 AES256-GCM-SHA384 CHACHA20-POLY1305; do
    options=(-cipher "ECDHE-ECDSA-$cipher" -groups "$group")
    try "TLS 1.2, ECDSA, $cipher with $group" ,200 p256 middle.pem
    options=(-cipher "ECDHE-RSA-$cipher" -groups "$group")
    try "TLS 1.2, RSA, $cipher with $group" ,200 rsa middle_rsa.pem
  done
done
options=()
try "TLS 1.2, P-384 site" ,200 p384 middle_rsa.pem
for scheme in rsa_pkcs1_sha256 rsa_pkcs1_sha384 rsa_pkcs1_sha512 rsa_pss_rsae_sha512; do
  options=(-sigalgs "$scheme")
  try "TLS 1.2, $scheme" ,200 rsa middle_rsa.pem
done
options=(-sigalgs rsa_pkcs1_sha1)
try "TLS 1.2, SHA-1 signature" ,000 rsa middle_rsa.pem
options=(-no_ems)
try "TLS 1.2, secret not bound to the handshake" ,200 p256 middle.pem
options=(-no_ticket)
try "TLS 1.2, no ticket" ,200 p256 middle.pem
options=(-verify 1)
try "TLS 1.2, request for a certificate" ,200 p256 middle.pem
options=(-Verify 1)
try "TLS 1.2, demand for a certificate" "server sent alert 40" p256 middle.pem
options=(-cipher ECDHE-RSA-AES128-SHA)
try "TLS 1.2, outdated cipher" "outdated cipher" rsa middle_rsa.pem
options=(-cipher AES128-GCM-SHA256)
try "TLS 1.2, key exchange without forward secrecy" "outdated cipher" rsa middle_rsa.pem
options=()
try "TLS 1.2, expired" "has expired" expired middle.pem
try "TLS 1.2, another site's name" "for another site" elsewhere middle.pem
try "TLS 1.2, untrusted root" "not from a trusted authority" stranger other.pem
version=-tls1_1
try "TLS 1.1" ,000 p256 middle.pem
version=-tls1_3
try "unrelated extra certificates" ,200 p256 "other.pem middle_rsa.pem middle.pem"
untrusted="not from a trusted authority"
try "expired" "has expired" expired middle.pem
try "not valid yet" "not valid yet" future middle.pem
try "another site's name" "for another site" elsewhere middle.pem
host=127.0.0.1 try "address" ,200 addressed middle.pem
host=127.0.0.1 try "another address" "for another site" addressed_else middle.pem
host=[::1] try "IPv6 address" ,200 addressed_long middle.pem
host=[::1] try "another IPv6 address" "for another site" addressed middle.pem
host=127.0.0.1 try "address written as a name" "for another site" misaddressed middle.pem
host=127.0.0.1 try "name only, visited by address" "for another site" p256 middle.pem
host=localhost. try "name with a dot at the end" ,200 p256 middle.pem
try "address only, visited by name" "for another site" addressed middle.pem
try "no names" "for another site" nameless middle.pem
try "for clients only" "not for servers" client_only middle.pem
try "unknown critical extension" "unsupported critical" odd middle.pem
try "1024-bit RSA key" "unsupported key" weak middle.pem
try "SHA-1 signature" "$untrusted" sha1 middle.pem
try "untrusted root" "$untrusted" stranger other.pem
try "self-signed" "$untrusted" alone ""
try "missing intermediate" "$untrusted" p256 ""
try "issued by a site" "$untrusted" from_site "p256.pem middle.pem"
try "chain past its length limit" "$untrusted" too_deep "below_short.pem short.pem"
try "length limit with a renewed authority below it" ,200 from_renewed_short "renewed_short.pem short.pem"
try "expired intermediate" "$untrusted" from_old old_middle.pem
try "authority limited to another name" "$untrusted" from_constrained constrained.pem
try "authority limited to this name, two steps up" ,200 from_below_fitting "below_fitting.pem fitting.pem"
try "authority kept from this name, two steps up" "$untrusted" from_below_excluding "below_excluding.pem excluding.pem"
try "authority limited by organisation" "$untrusted" from_organised organised.pem
try "authority limited by organisation, nameless site" ,200 unnamed organised.pem
try "authority limited by organisation, two steps up" "$untrusted" from_somebody "somebody.pem organised.pem"
try "authority with a name outside its limits" "$untrusted" from_misnamed "misnamed.pem fitting.pem"
try "authority with a name inside its limits" ,200 from_named "named.pem fitting.pem"
try "renewed authority with a name outside its limits" ,200 from_renewed "renewed.pem fitting.pem"
try "authority that forbids equal policies" ,200 from_unmapped unmapped.pem
try "authority that demands a policy" "$untrusted" from_demanding demanding.pem

web=$((port + 100))
"$here/free_ports.sh" "$web" $((web + 1)) $((web + 2))
python3 -m http.server --bind 127.0.0.1 "$web" > web.log 2>&1 &
servers+=($!)
disown

openssl req -new -x509 -key other.key -subj /CN=middle -days 30 -out impostor.pem
list() {
  local name=$1 issuer=$2 key=$3 scope=$4 revoked=$5
  shift 5
  : > list.txt
  for leaf in $revoked; do
    printf 'R\t400101000000Z\t200101000000Z\t%s\tunknown\t/CN=%s\n' \
      "$(openssl x509 -in "$leaf.pem" -noout -serial | cut -d= -f2)" "$leaf" >> list.txt
  done
  echo 01 > number.txt
  printf '[ca]\ndefault_ca=d\n[d]\ndatabase=list.txt\ncrlnumber=number.txt\ndefault_md=sha256\ndefault_crl_days=5\ncrl_extensions=e\n[e]\nauthorityKeyIdentifier=keyid:always\n%b' "$scope" > list.conf
  openssl ca -gencrl -config list.conf -cert "$issuer.pem" -keyfile "$key.key" "$@" -out list.pem 2> list.log ||
    { cat list.log >&2; exit 1; }
  openssl crl -in list.pem -outform DER -out "$name.crl"
}

answer() {
  local name=$1 issuer=$2 signer=$3 state=$4 leaf=$5 serial
  shift 5
  serial=$(openssl x509 -in "$leaf.pem" -noout -serial | cut -d= -f2)
  case $state in
    good) printf 'V\t400101000000Z\t\t%s\tunknown\t/CN=x\n' "$serial" ;;
    revoked) printf 'R\t400101000000Z\t200101000000Z\t%s\tunknown\t/CN=x\n' "$serial" ;;
    unknown) ;;
  esac > "$name.txt"
  echo unique_subject=no > "$name.txt.attr"
  openssl ocsp -index "$name.txt" -CA "$issuer.pem" -rsigner "$signer.pem" -rkey "$signer.key" \
    -issuer "$issuer.pem" -cert "$leaf.pem" -no_nonce -noverify -respout "$name.ocsp" "$@" > "$name.log" 2>&1 ||
    { cat "$name.log" >&2; exit 1; }
}

listed() { printf '%scrlDistributionPoints=URI:http://localhost:%s/%s.crl\n' "$site" "$web" "$1"; }
for name in clean gone stale ageless forged shard authorities missing garbage plain; do
  make "on_$name" middle P-256 "$(listed "$name")" -days 30
done
make on_stalling middle P-256 "${site}crlDistributionPoints=URI:http://localhost:$((web + 2))/clean.crl\n" -days 30
make silent middle P-256 "$site" -days 30
make on_both middle P-256 "$(listed clean)\nauthorityInfoAccess=OCSP;URI:http://localhost:$((web + 1))/\n" -days 30
make asks_good middle P-256 "${site}authorityInfoAccess=OCSP;URI:http://localhost:$((web + 1))/\n" -days 30
make asks_bad middle P-256 "${site}authorityInfoAccess=OCSP;URI:http://localhost:$((web + 1))/\n" -days 30
make listed_middle root P-256 "${ca}crlDistributionPoints=URI:http://localhost:$web/middles.crl\n" -days 30
make under_listed listed_middle P-256 "$site" -days 5
make mute_middle root P-256 "${ca/,cRLSign}crlDistributionPoints=URI:http://localhost:$web/empty.crl\n" -days 30
make under_mute mute_middle P-256 "$(listed mute)" -days 30
make delegate middle P-256 'keyUsage=digitalSignature\nextendedKeyUsage=OCSPSigning\n' -days 5
make pretender middle P-256 'keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' -days 5

list clean middle middle "" silent
list gone middle middle "" "silent on_gone"
list stale middle middle "" "" -crl_lastupdate 20200101000000Z -crl_nextupdate 20200201000000Z
list ageless middle middle "" "" -crl_lastupdate 20200101000000Z -crl_nextupdate 20400101000000Z
list forged impostor other "" ""
scope="issuingDistributionPoint=critical,@p\n[p]\nfullname=URI:http://localhost:$web"
list shard middle middle "$scope/another.crl\n" ""
list authorities middle middle "$scope/authorities.crl\nonlyCA=TRUE\n" ""
list plain middle middle "$scope/plain.crl\nonlyuser=TRUE\n" ""
list middles root root "" listed_middle
list empty root root "" ""
list mute mute_middle mute_middle "" ""
head -c 100 clean.crl > garbage.crl

unsure="cannot tell if it was revoked"
gone="certificate was revoked"
try "list without it" ,200 on_clean middle.pem
try "list without it, limited to sites" ,200 on_plain middle.pem
try "list with it" "$gone" on_gone middle.pem
try "outdated list" "$unsure" on_stale middle.pem
try "list from 2020 that says it is good until 2040" "$unsure" on_ageless middle.pem
try "list signed by an impostor" "$unsure" on_forged middle.pem
try "list for other certificates" "$unsure" on_shard middle.pem
try "list for authorities only" "$unsure" on_authorities middle.pem
try "list that cannot be fetched" "$unsure" on_missing middle.pem
python3 - $((web + 2)) <<'PY' &
import socket, sys
server = socket.create_server(("127.0.0.1", int(sys.argv[1])))
open("stalling", "w").close()
stalled = server.accept()
answering = server.accept()[0]
answering.recv(4096)
answering.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + open("clean.crl", "rb").read())
PY
servers+=($!)
disown
for _ in $(seq 100); do [ -e stalling ] && break; sleep 0.05; done
try "list after one stalled download" ,200 on_stalling middle.pem
try "list cut short" "$unsure" on_garbage middle.pem
try "list from an authority not allowed to sign one" "$unsure" under_mute mute_middle.pem
try "revoked intermediate" "authority in the chain was revoked" under_listed listed_middle.pem
try "month-long certificate with no source" "$unsure" silent middle.pem

answer good middle middle good silent -ndays 5 -resp_no_certs
answer bad middle middle revoked silent -ndays 5
answer unknown middle middle unknown silent -ndays 5
answer forever middle middle good silent
answer swapped middle middle good on_clean -ndays 5
answer delegated middle delegate good silent -ndays 5
answer delegated_bad middle delegate revoked silent -ndays 5
answer pretended middle pretender good silent -ndays 5
try "stapled: good" ,200 silent middle.pem good.ocsp
try "stapled: revoked" "$gone" silent middle.pem bad.ocsp
try "stapled: unknown" "$unsure" silent middle.pem unknown.ocsp
try "stapled: no end date" "$unsure" silent middle.pem forever.ocsp
try "stapled: about another certificate" "$unsure" silent middle.pem swapped.ocsp
try "stapled: signed by a delegate" ,200 silent middle.pem delegated.ocsp
try "stapled: revoked, signed by a delegate" "$gone" silent middle.pem delegated_bad.ocsp
try "stapled: signed by an ordinary site" "$unsure" silent middle.pem pretended.ocsp
answer clean_bad middle middle revoked on_clean -ndays 5
try "stapled: revoked, though the list is clean" "$gone" on_clean middle.pem clean_bad.ocsp
python3 - <<'PY'
data = bytearray(open("good.ocsp", "rb").read())
data[-5] ^= 1
open("broken.ocsp", "wb").write(data)
PY
try "stapled: broken signature" "$unsure" silent middle.pem broken.ocsp
try "stapled: useless, then a clean list" ,200 on_plain middle.pem swapped.ocsp
try "stapled: useless, then a list with it" "$gone" on_gone middle.pem swapped.ocsp

answer live middle middle good asks_good -ndays 5
answer live_bad middle middle revoked asks_bad -ndays 5
cat live_bad.txt >> live.txt
openssl ocsp -port $((web + 1)) -index live.txt -CA middle.pem -rsigner middle.pem -rkey middle.key -ndays 5 > responder.log 2>&1 &
servers+=($!)
disown
until grep -q waiting responder.log; do kill -0 $!; done
try "asked: good" ,200 asks_good middle.pem
try "asked: revoked" "$gone" asks_bad middle.pem

kill "${servers[@]}" 2>/dev/null || true
servers=()
rm -f clean.crl gone.crl
try "kept list without it" ,200 on_clean middle.pem
try "kept list with it" "$gone" on_gone middle.pem
try "kept answer" ,200 asks_good middle.pem
version=-tls1_2
try "TLS 1.2, stapled: good" ,200 silent middle.pem good.ocsp
try "TLS 1.2, stapled: revoked" "$gone" silent middle.pem bad.ocsp
echo "$failures failures"
[ "$failures" = 0 ]
