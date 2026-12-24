#!/bin/bash
# Starts slapd with the directory that auth-ldap*.txt expect: plain and StartTLS on port $2, LDAPS on the next one.
# Usage: auth-ldap-slapd.sh DIR PORT. The process id is in DIR/slapd.pid. DIR/ca.pem is the certificate to trust.
set -e
dir=$1 port=$2 schema=/etc/ldap/schema modules=/usr/lib/ldap
rm -rf "$dir"; mkdir -p "$dir/db"; cd "$dir"

ec() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes "$@" 2>/dev/null; }
ec -x509 -days 3650 -keyout ca.key -out ca.pem -subj "/CN=Test CA"
for name in localhost client; do
  ec -keyout $name.key -out $name.csr -subj "/CN=$name"
  openssl x509 -req -in $name.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $name.pem -days 3650 -extfile <(echo "subjectAltName=IP:127.0.0.1,DNS:localhost") 2>/dev/null
done

cat > ad.schema <<'SCHEMA'
attributetype ( 1.2.840.113556.1.4.221 NAME 'sAMAccountName' EQUALITY caseIgnoreMatch SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )
attributetype ( 1.2.840.113556.1.4.656 NAME 'userPrincipalName' EQUALITY caseIgnoreMatch SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' SINGLE-VALUE )
objectclass ( 1.2.840.113556.1.5.999 NAME 'adUser' SUP top AUXILIARY MAY ( sAMAccountName $ userPrincipalName ) )
SCHEMA

cat > slapd.conf <<CONF
include $schema/core.schema
include $schema/cosine.schema
include $schema/nis.schema
include $schema/inetorgperson.schema
include $dir/ad.schema
modulepath $modules
moduleload back_mdb
moduleload memberof
pidfile $dir/slapd.pid
TLSCACertificateFile $dir/ca.pem
TLSCertificateFile $dir/localhost.pem
TLSCertificateKeyFile $dir/localhost.key
TLSVerifyClient allow
sizelimit size.soft=40 size.hard=60 size.pr=20 size.prtotal=unlimited
database mdb
suffix "dc=example,dc=com"
rootdn "cn=admin,dc=example,dc=com"
rootpw adminpw
directory $dir/db
access to attrs=userPassword by anonymous auth by dn.exact="cn=vault,dc=example,dc=com" write by * none
access to * by * read
overlay memberof
CONF

person() { # uid, cn, sn, password, more lines
  printf '\ndn: cn=%s,ou=Users,dc=example,dc=com\nobjectClass: inetOrgPerson\nobjectClass: adUser\ncn: %s\nsn: %s\nuid: %s\nuserPassword: %s\n%b' "$2" "$2" "$3" "$1" "$4" "$5"
}
{
  cat <<'LDIF'
dn: dc=example,dc=com
objectClass: dcObject
objectClass: organization
dc: example
o: Example

dn: ou=Users,dc=example,dc=com
objectClass: organizationalUnit
ou: Users

dn: ou=Groups,dc=example,dc=com
objectClass: organizationalUnit
ou: Groups

dn: cn=vault,dc=example,dc=com
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: vault
userPassword: vaultpw

dn: cn=we\2Cird \28x\29 *\3D\23\2B\3B\5C\22\3C\3E,ou=Users,dc=example,dc=com
objectClass: inetOrgPerson
cn: we,ird (x) *=#+;\"<>
sn: weird
uid:: d2UsaXJkICh4KSAqPSMrO1wiPD4=
userPassword: weirdpw

dn:: Y249SsO8cmdlbixvdT1Vc2VycyxkYz1leGFtcGxlLGRjPWNvbQ==
objectClass: inetOrgPerson
cn:: SsO8cmdlbg==
sn: J
uid:: asO8cmdlbg==
userPassword:: asO8cHc=

dn: cn=nopw,ou=Users,dc=example,dc=com
objectClass: inetOrgPerson
cn: nopw
sn: nopw
uid: nopw
LDIF
  person alice "Alice Smith" Smith alicepw 'cn: alice\nsAMAccountName: ASmith\nuserPrincipalName: alice@example.com\nmail: alice@example.com\nemployeeType: Staff\n'
  person bob bob Bob bobpw 'userPrincipalName: bob@example.com\nemployeeType: Contractor\n'
  person twin "Bob Two" Bob bobpw
  person twin "Bob Three" Bob bobpw
  person many many many manypw
  cat <<'LDIF'

dn: cn=admins,ou=Groups,dc=example,dc=com
objectClass: groupOfNames
cn: admins
member: cn=Alice Smith,ou=Users,dc=example,dc=com

dn: cn=Dev Team,ou=Groups,dc=example,dc=com
objectClass: groupOfUniqueNames
cn: Dev Team
cn: devteam
uniqueMember: cn=Alice Smith,ou=Users,dc=example,dc=com
uniqueMember: cn=bob,ou=Users,dc=example,dc=com

dn: cn=posix,ou=Groups,dc=example,dc=com
objectClass: posixGroup
cn: posix
gidNumber: 1000
memberUid: alice

dn: cn=odd\2Cgroup,ou=Groups,dc=example,dc=com
objectClass: groupOfNames
cn: odd,group
member: cn=we\2Cird \28x\29 *\3D\23\2B\3B\5C\22\3C\3E,ou=Users,dc=example,dc=com
LDIF
  for i in $(seq 100 199); do printf '\ndn: cn=many%d,ou=Groups,dc=example,dc=com\nobjectClass: posixGroup\ncn: many%d\ngidNumber: 2%d\nmemberUid: many\n' $i $i $i; done
} > data.ldif

PATH=$PATH:/usr/sbin
slapd -f slapd.conf -h "ldap://127.0.0.1:$port ldaps://127.0.0.1:$((port + 1))"
for _ in $(seq 50); do ldapwhoami -x -H "ldap://127.0.0.1:$port" >/dev/null 2>&1 && break; sleep 0.1; done
# Added over the wire, so that the overlay fills memberOf in.
ldapadd -x -H "ldap://127.0.0.1:$port" -D cn=admin,dc=example,dc=com -w adminpw -f data.ldif >/dev/null
