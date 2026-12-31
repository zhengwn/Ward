import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

export const FIXED_NOW = '2028-01-01T00:00:00.000Z';

export const RAW_SECRETS = {
  nginxProxyPassword: 'Ng1nxPr0xyPass!',
  systemdEnv: 'Syst3mDEnvSecret!',
  systemdExecKey: 'Syst3mDCl1KeySecret!',
  dockerfileArg: 'D0ckerArgS3cret!',
  dockerfileEnv: 'D0ckerEnvS3cret!',
  dockerfileRun: 'D0ckerRunPass!',
  composeMap: 'C0mposeMapSecret!',
  composeList: 'C0mposeListS3cret!',
  shortSecret: 'hunter2',
  k8sEnv: 'K8sEnvS3cret!',
  k8sSecret: 'K8sStr1ngDataSecret!',
  secretFilenameAws: 'AKIAZ7Q2W8N4R6T1Y3UP',
  trapGit: 'G1tTrapSecretValue!',
  trapNodeModules: 'N0deModulesTrapSecret!',
} as const;

export const ALL_RAW_SECRETS: readonly string[] = [
  RAW_SECRETS.nginxProxyPassword,
  RAW_SECRETS.systemdEnv,
  RAW_SECRETS.systemdExecKey,
  RAW_SECRETS.dockerfileArg,
  RAW_SECRETS.dockerfileEnv,
  RAW_SECRETS.dockerfileRun,
  RAW_SECRETS.composeMap,
  RAW_SECRETS.composeList,
  RAW_SECRETS.shortSecret,
  RAW_SECRETS.k8sEnv,
  RAW_SECRETS.k8sSecret,
  RAW_SECRETS.secretFilenameAws,
  RAW_SECRETS.trapGit,
  RAW_SECRETS.trapNodeModules,
];

import { TEST_TLS_CERT_PEM, TEST_TLS_KEY_PEM } from './fixtures/tls.js';

export const TEST_TLS_CERT_IMPORT = TEST_TLS_CERT_PEM;
export const TEST_TLS_KEY_IMPORT = TEST_TLS_KEY_PEM;

// Test-only PEM fixtures generated offline with openssl (not secrets).
export const EXPIRED_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICtzCCAZ+gAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMV2Fy
ZCBUZXN0IENBMB4XDTIwMDEwMTAwMDAwMFoXDTIxMDEwMTAwMDAwMFowFzEVMBMG
A1UEAwwMZXhwaXJlZC50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAw5IQbFl3BCh68GL9sZdgZ+PaoZ1P9YyaIQqH5pmxkSMu1z9iZAH14k4TDyMg
2p3PKXc9B8NVD9uHOxQIVKbv/tyq2pAP5PDtcJEUWbTGsn5v5sfCvSWn3kUxx3MP
vTVCUAkNED3dQnwfaGNHYTOoHJg5w02WXZix2DbcD1U6ZWu+hNPsaz7suC+/8car
jPPpQtO8Ycw6GSmf50vkZVW+hDHumeP3V10t9LIDWId1x6vjjTzMKt8E0xt/+1hF
sPDZOwUc1sxXtV9m3aRm3yQYc7Wa1Xo+F8bY7BCZPJWpF0FBwcHqF7HS+uT2iCqE
bo2pjy3dfXfElMqiy1JRhYFhMQIDAQABow0wCzAJBgNVHRMEAjAAMA0GCSqGSIb3
DQEBCwUAA4IBAQBRGxRYvMEN2fG684XiRcfzc/qhl1IaLaSjt00TSftQFIpd/FPR
7Is0EoTdW/Osw3C//uZ+Uki3QoQpnXFCUeh/zp5Ee9uNdohOU76/4MRx43ICEKdq
qGGwlZ4JMwbsL++5EBKXnS8tUyqa9VzFprS+IFgD90Wo5EXlvy2F1KA443nJofms
b5RJx7/7J447Cs0bAMqCXLbR/DI4ir+wg110pViZ/iyCr8IqKcFwg+SV6OP9Mkm0
wy0NULQQbNI5QzKrq4FHMTHZOP26+evLtEcZs2TltyEUrP2p/w3xG21VnsTiaA/7
KutQ2qmZnJik6xbavs0jBiAYmI/rA0nr83x6
-----END CERTIFICATE-----
`;

export const FUTURE_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICtjCCAZ6gAwIBAgICEAEwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMV2Fy
ZCBUZXN0IENBMB4XDTM1MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowFjEUMBIG
A1UEAwwLZnV0dXJlLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIB
AQDSrVgPSEM2MygfqVmwvDGQebG4oxoHRa3Q4kxlkQSTm+CG73W3OsPQaJgFh6Xa
zXSPBR1/lGluLhnsJwPl0+9VXtB/A8jm8XpMmsJIIS0diK2v8EEFgtqjWTz7sS02
n7EkXMCsZp8T7Gg/hJabN3aM+MMQe/edYzRYREFRjXyGDqv5jV6CkUOI4jOLdjo8
xAaqeSR4L03ttMZPIiXTuPXUZh8+hReFL5KgPPQW3jdDDiMJp9hiUoUfsoXBSEuA
NWmhTs8M4BPbeS+NnAxS5Q7A+X9aDvugU5amPAKAs//+5HHutAFgsgzt4GEjxHho
hfLkJVyRFXbD+EtrUnqHIP+fAgMBAAGjDTALMAkGA1UdEwQCMAAwDQYJKoZIhvcN
AQELBQADggEBAIonvdaOpbdRv5t180At92nm76b6dw/grfgOBOzGIz0Ib+voQmd8
+8Dp7En2FadYXLNPmWDxDCbYvQNSht0cwSQKYoylwcT831JAD4iDEM9EF0bOhjPn
IKrZe/D+7pF7rv9+iW5SLEvdDSPk+yUag7Hom3HDPVQ7ZH+XlNde2XrJI9AGjRqX
/Gb8spGDTbU50iAQmi4ULQlrK0B8iNl2BLWT+1H08sT25OHLbh2xGJttqJAEHaOG
Vu9oSp23m63cXGxNnqHdGxt6zxdHOHuYOc7EjqQSXhsaT8HoR8Ro2QSNBjGfOGKJ
taLP0PjiM6fDxtSop4+IAM4gBmuWkaKgVas=
-----END CERTIFICATE-----
`;

export const SHA1_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICpDCCAYwCCQDd3kfuCVmS2jANBgkqhkiG9w0BAQUFADAUMRIwEAYDVQQDDAlz
aGExLnRlc3QwHhcNMjYxMjMxMDY0MjQwWhcNMzYxMjI4MDY0MjQwWjAUMRIwEAYD
VQQDDAlzaGExLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDA
KMgHbodsULgJ7dwOYRnRbDJASqXaG1LfsWuVU0pbxhrgO9ayIFVaQ33xnTWkZTJk
aeNVDTyTq/WnWP0DOwPoKg0cyS7PJAaryALfe3MQdxOYHjgpbU3wO9/DjIbYwL5J
ru28+2HGbKH8fDyAU60CRDsgB1hTrzw0AT5ZwpE4uHO3Rt63yoT7T8fF3adsy556
M4Q315jJu7BAc6iNPk18bptATWBkKcsvhFkeEyQ0DcHt6RWakskYsS+lnKoEVrGT
1IfhCSEIcMid5CnAfq3u+UNd1fZJCNJJvKHHu1UZHJIXk6lXF+9McmYmXGmN5htN
vcYfnG4+xLN6NuTVqUYbAgMBAAEwDQYJKoZIhvcNAQEFBQADggEBAIX5405CEtbL
s9dLlrtuOip/leZqnxKWe8tTk3g4qzvReqHHd7q2rn5z4sO3xDDT9WJ+p3YZX9wm
XDo1nXOUn+WxRYfDofX+tUCP+sa4VMyQrm4t0G1cEStrFIUnpxcfiLC9IDOSfAn+
CsPvdM8IXHMODw4l7QHnYWFi2qHqolNGufH45c9h48SbTSHTp01MC10zB4P2z+51
/iStMT8Z1QP8IShKdzvzrNfvLar0Toahh6o7Ou1V1QXX+yRjaLjFMiCmdiY4N3uJ
FNeExwnDRWRyMS7OJRVdCmnjg460UdF7l9prWpGjj0CGhk2oIxpXXdbS1u1cXSgO
j3GLWPUU2Sg=
-----END CERTIFICATE-----
`;

export const MD5_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIICojCCAYoCCQCS/WHLqISrjDANBgkqhkiG9w0BAQQFADATMREwDwYDVQQDDAht
ZDUudGVzdDAeFw0yNjEyMzEwNjQyNDBaFw0zNjEyMjgwNjQyNDBaMBMxETAPBgNV
BAMMCG1kNS50ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzdS+
m4UfYDEsKkxpRKqMDhi3gl57Epe55qZnWfNJpKXCcTuK8cj7Y2kSO8E6zWBQZJUd
2Qfu4QpxHN8GJGXh2JnD4vctR3Drg06y0PjEkxrkUobbwRkQNtlBftSbpS4Po3HQ
rrq4JP320josAm9nWGtK7N0FTi6+m9eoNr4Xld0b+Co6wFdZpDBpG2jBAPzSx4RB
z/5XZmzU2wY7WHzvfhzk5q0e7IDFCW4nV1l3263qEc3Q0bD6I9u8FXY6EfT2UHrZ
CFsLkIe5tZ/eLtssPPJP7mLx3P9JA6JqYKaNifd9iyf5g/dyQqtNZpL4nIlehmUm
p45Ct45kSJE3fl6gKwIDAQABMA0GCSqGSIb3DQEBBAUAA4IBAQCfhyukhNCVKpKB
+Hn3yhXriEXCa+zTpSOPvYZJX/u2hjRdsSFk/+NHAprUSl0FM0wP3UnkQeZxtOo/
b3yupZBIRabb6x4Ka+17pQALGl5h7E+AINij5BWINSXhEiTInz38n/i4jRlc0rkW
g6B5Cz+hk4L+/jD1zwaRyMH2wSfMIzW+Wtl0lLJ/RO2DUE2k9AdmrOs8HQjeeSk7
z7A6mcwLk3kzlcBSKjGjvcWls0BpwJ1JHEl9swlfbtBD3Vr6GG521dPrvn4pBnrP
CJkO6fUS8kKfb2OAkqtBtS79dXpwcN+ShSpjxkSbRdWApgpDeKXxt19J6H/nJTwp
H8fZV5sr
-----END CERTIFICATE-----
`;

export const RSA1024_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBpTCCAQ4CCQDrh9E6fwZQZzANBgkqhkiG9w0BAQsFADAXMRUwEwYDVQQDDAxy
c2ExMDI0LnRlc3QwHhcNMjYxMjMxMDY0MjQwWhcNMzYxMjI4MDY0MjQwWjAXMRUw
EwYDVQQDDAxyc2ExMDI0LnRlc3QwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGB
ANES9wOLMkrHOGrJ1xlGxFmO83weZ6pkPY1zozUZ2KZYV6ayhufbjXk6KyLBTfh/
Zkg9IkG1okxgU6MRzkiw1oA3y0WuItpE+Vqhx6UJNZtL0kHlPLDOhcpPjQFGy9am
agzXdYAkwmkesuA0dDXhFue3DsyNLzdtetRbFIvnGfyZAgMBAAEwDQYJKoZIhvcN
AQELBQADgYEAHRRXuykZDJV9gwCzfzpRAU9zXxUrlSIkJF9UYsf/VxLy2LA8sXCs
NnChvA1LJSpamCoPX1qGjSjRcz/WbkTWuNRZkADKa705/KbjitGdldu07XR/FGW7
lBbyKXPKfxZiX8znNfuLBc+FqQnYxqAqD2iYiR20dxM+miLHou73xQ4=
-----END CERTIFICATE-----
`;

export const RSA1024_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBANES9wOLMkrHOGrJ
1xlGxFmO83weZ6pkPY1zozUZ2KZYV6ayhufbjXk6KyLBTfh/Zkg9IkG1okxgU6MR
zkiw1oA3y0WuItpE+Vqhx6UJNZtL0kHlPLDOhcpPjQFGy9amagzXdYAkwmkesuA0
dDXhFue3DsyNLzdtetRbFIvnGfyZAgMBAAECgYEAiRWxRu6O9D75+/MKCXXAKqSz
e4+IE04UmdnXimq/BhropdFq6T2o3nLIc8phcG1ASF9lRcZtezyxujtjkX/5s/r+
S5CM/5/6ZpUe4WZ3UwMbcUcbgDj/518ustJr7Own3DfXFmtmyG62lNEQvzrgonh6
owjr6vm7kryKIY05EAECQQDn6bJob9QVAgLNFOaBu5/8PuqjL/lKBvWCkMyVKvU0
DEupwbmVFTdhZTVdH9c1h+kbBY5P/dAV15uIu7YWTYqZAkEA5soCkLsSW9M/ygmY
e4V7l1xc2UzXbEiLU4dx1D446I1yu1umkQcWjWq4DRAbYFuXVFrQ8fxXPcROoaUr
DzlCAQJAaDEymoFDg3y3zXPKbBbjtex+dnqjQYMG4nYztADs0UmE5OvIeRZjHzrd
Us1vXvmE3UMNwRqDVozbr/7FvBdyYQJAbfki4c6Sv/jY87BA3dNMgmK7x7xLBslG
wuXOwwFnYsFMQ6U3qPIEuBx7WZYsRW0/ni2sVTMWa1No2LP44cc6AQJAbliQskjv
F8EltiSQuR85h5IIZGIjyvk3S0u1fwdkLtqtG56BMYjpOvX7r1no85/2TNuWXn6M
Lm5ZU2sHROixxA==
-----END PRIVATE KEY-----
`;

export const EC224_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIBBjCBtQIJAMSXl3hG2NhVMAoGCCqGSM49BAMCMBUxEzARBgNVBAMMCmVjMjI0
LnRlc3QwHhcNMjYxMjMxMDY0MjQwWhcNMzYxMjI4MDY0MjQwWjAVMRMwEQYDVQQD
DAplYzIyNC50ZXN0ME4wEAYHKoZIzj0CAQYFK4EEACEDOgAEk6ka2UzGTK35rChr
bVtkaQCZsRWGaSful64Hx7xvWgMnlBUEhP068kvXJ3YFqTs8MXwUqcXIF9cwCgYI
KoZIzj0EAwIDQAAwPQIdAJRHwnCHs19Dsf8qUtPy0vIS0J0UQyQ3/BG3VwYCHFGt
Xb2ZAJKoERJ9YHVlTHlbde/YtUhJa6vdqdk=
-----END CERTIFICATE-----
`;

export const EC224_KEY_PEM = `-----BEGIN EC PRIVATE KEY-----
MGgCAQEEHF/2+goQvv9Rr9/RZiK4xfvggQfGvogJJ73PtnSgBwYFK4EEACGhPAM6
AASTqRrZTMZMrfmsKGttW2RpAJmxFYZpJ+6XrgfHvG9aAyeUFQSE/TryS9cndgWp
OzwxfBSpxcgX1w==
-----END EC PRIVATE KEY-----
`;

export const OTHER_KEY_PEM = `-----BEGIN RSA PRIVATE KEY-----
MIIEogIBAAKCAQEAm2PbSwgG/JWVGh4bpVGEGFf7bSZoYU270HqTAJpD/20Eeg76
DrwGbLbuoDe9RRY899BKHS+m/aGt0SJkZCXFCX90mRfITng9cjmDXMGjwy4HzJRL
Gz5oxKdU5Vkny4Z1tVPTdNuxxxkn3q9OjsiUs2kTx7CKreu9Ks4bYzwIz1Uc6fiS
Mpj/ZikdafXGBaTND+sFvtBdb6halDniZ3DjboVk81sI8FHMSbrAYRSvONPDJbqJ
YPczAG3mKKqTOSlSDTaHThAXHjzmkanPDYjYie4sJt582RnHQLc4uNDNnMenCKuO
dHQw5qIhZt5lIbZrMAgEtFIos/AZs0wnYMjtZQIDAQABAoIBAAsQLvrGlYjCNZ1o
a1t31EnPac05oNDcsfSD5ZdzZEf5QQpXqqIF7QcsdwzdKxKSJMEYCU7Op7sDGdb7
9d3TepXUhz6nHNHJacaKJboi5z/sNQ3xuO81oEvwBfFWSakJ57ODRljZk2yzc808
+gDccwna/1eGUDlVwWAc0IJeMdpg/olbrjjgPvRucX0l+VQ3xmYiXNyEns1pqkJY
IYGZozlO1hKvJemmqxJoMG2IL+xulO72D6SJ592v09AWvSNv9ZuxU+kFNKEkdQ3y
u1VT7rYJ8PIdMDYhkRUG/n2oC8knqPVVYZQLiHovllCaqK0n9mVGlThd5KfWiPxX
GFaS1jkCgYEAyJI3zRxu3qThKhLBvq4NdPSjF4KGtn+PK9Avp9DbWVAPuOMECGJc
H3PzYWLrQGZRWurlr+Tsg2L6H4IeyqKh2dKd0gwx/fUVDIq/1viToK0LqYWFlv8/
XzCNtSCGHjPT7SdqZTnRvgswkU+xqRPs6h0sHqwJIYdtSQArEiT2138CgYEAxlU3
oWTQtRKfvSgMf+zDa/kA4XVgLxxnVBLN/szWdFcvzt/hxx8109cGv8o50AJS7cvX
AtHgFqyAiDgEh2YT+fLkOVpix/EGJ11IfGm1rrOzRbojjR3l3JBSlFkOzaEqCUUX
FZ5th7in2gm7+L6jA3mDNaTrJx66u3lMD1ORTRsCgYA2/vDSCwPThL5AvRfm4u7J
rPKzVZT+oYduag1HJJugp7VH6ueGLQI5lZ+cinUbGXMhTNtiGZFIjXEsBo/O3D0o
7vlbSQDEM9lrsPfdSBeirRBPkU8KEj8cKMIScjKUQX3Qv0gLLYl3ZLYSghmi1NXX
c9xPJLj0OqAarjMhLIWKnQKBgECnPv9J0g91BsWu7IQ3Nm1YOsVEchppc/WgO664
L6C1W0xhB0TWE8H+8qBK2BXK7CXAsVKmABrkGPJO8IsC57gvSd64bEMpewwSCLMl
8qgExIgSacxy1p/UHFdnwL+frghfkWrmvmXj+DPHwJMR8ioLzo4KOO4DwnOi0vyc
DV3JAoGAb1Alr03G9v8o2eF/IK2wse5nL+0hxzF/2xN/Py6pyIItqhPGjz1YAXOG
jTVcmR2iIbqT37f9HFE8jHyfGhJei5rnJn9g+zcXG4u7eMiW8dv5jNdrttM4DY/R
EDEBBrFVZKV0vtiyZ36y3v2OomMv6cklb5UMxbDu6C0U6bVhxHo=
-----END RSA PRIVATE KEY-----
`;

export const ENCRYPTED_KEY_PEM = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQIXlGFXKsi0hoCAggA
MB0GCWCGSAFlAwQBKgQQF3IlIlxWacimKLroP4SmNgSCBNAWJgiiuPC1UfGibYCq
19HZfVDFZEYSXX1bTOxUyCPVU7ptuwsEhL5VkvAVs9JAicFzxM636sr2Maf1vXaA
Dc0c45mwyrHA9MCYX1o6PFtXOV3LfUE58mi0wZRjG3XDVCSjwURnxRCrLvjNRZMv
HvDff6zW3d2+m6OkXtBopqU9K1zId3RGzciagNqRJHJBbYisOcVad2ZhSxXEwAjY
oVHQP1gX/PGpBailVRAVCBbBUkTolMvnoOSNarf/5bljdSZGCPswUD0bATeuyA8n
HF8XDabuxdKAe/B3Mg3doRbw6094cA9fr2en6dcuIlCdeP5oB6kW3U1peNAlLM/C
O3RnB6kDfb8gh1CkrYTTfEcV/MpLWUuaXSi0dqknIJ+Le9namoogJxeLOTjmzrCY
AiXdJvlWuCIU3O5f70Mm+M/jxd6S+E7xQWmmgRULfxOQ5obLeZbz9ga092PbfRFL
ZbBBfScMK8XzyWeBswOnB4uJF4JrkjarHpk2N8ss4wE3ftSEDEGSIUtIxvPnwav6
Xt92k6LPhsQLMsGcMjqYlN5z7mS8zQ7mZ4/UXsuzYMZ2iq5R39OmOWBmVur3OkSg
24SIAe/Wa/Qa/t5dPt+/Bt7vcbas+2mei2BI9+5XJmX9W3q11k8SGFeBlYmjrjVf
7QPpsZRcJABUYOjzuQeucK4zFr6yWxJC/O/td+BvszvYiHLqNv8VNtkFl625zRpj
7wiv1Z5rYwvBoB2CpthB0c39imfcmr/In/E0s6bQEe061iRZdPpL40jYDaTlldRi
jMaq26gDvc2pS+FKt0H3QwsHwQjDYNNpkacOcBrc6020sZdRZFRYt603SPwA9ueC
F+J2hNNpZlITovY0Pp3mslW/ZR9IvpzGNcft7oapSu5dx5vkMWfpUO7MR7hV8s++
TJLoRT/QwlUtkSSTMlS3INXZC1YyjkBUVITY0f0anAK1pvIZ8IpJY8JXoNGRnFr0
M5D4EtNe+F2OGvTB3sHZJKte//DiWxbgQqzcHrBg1bj/xaaAN4fC5yI0H2Ckzy01
VC0enAAYEwwoHTPy26T1N5hyQQ69br6YYSG+cf8jl2KK2Ti2kVPHv4W4ACEvF5G1
iD7Yivi+sptj6T+YDEWGn4p1yK/8DDB0ivyRQEwQJ23Da+gGZDVzlkK0WGapbJA9
HkZi0ocumfX6rpzqX8yTOuan04z+B6QPmQhL1hUVGAprXG0T8pHJfZefzeW5mzEC
eHfpurb6FwLhb+bzQa6vE9pVwEzojJ3YOL0SmeB8mH8oemoPyzc47Kfsu4B6CDcW
fPxdZqRcUlBMxw4zXC7+QnV2Zsx1dqoSBC9071IPK/SZq1YLRNTzWc9Jn9rCC+Xn
Bx1lDVuE1Z1t0WfeNpu1+KHGyQvRp2ZDmRkRqfmPicX1EAPuvU4SAJqZlg6tyq6Y
dUB/GqlwVqmo68nQYjNW6c4UJPEy/HvTWLSTeL5UxJGnBWui3gRf7vpUDEdwBSEN
FnPuRO2EPVfDDoeEEtvnTCZb6V5UjwtLVRO8wcvis9Ueuuj6qEL3HjXki7a4yG/P
E+Am/w+onCm3SvisE9+BWUKJqEBCcoDBHa4VJcnPduFPg/4SRx2L9xqk7Fo3frAD
Vkwc7lQ5TVA+gPzXTGS696Uy1g==
-----END ENCRYPTED PRIVATE KEY-----
`;

export const MALFORMED_CERT_PEM = `-----BEGIN CERTIFICATE-----
not-base64-data
-----END CERTIFICATE-----
`;
// ---- Vulnerable fixtures (runtime temp-dir content; no static config files committed) ----

export const NGINX_VULNERABLE = [
  'http {',
  '  server_tokens on;',
  '  server {',
  '    listen 443 ssl;',
  '    ssl_certificate /etc/ssl/a.crt;',
  '    ssl_protocols SSLv3 TLSv1.1 TLSv1.2;',
  '    ssl_ciphers HIGH:RC4-SHA:!aNULL:!MD5:3DES-CBC;',
  '    add_header Access-Control-Allow-Origin "*";',
  '    add_header X-Content-Type-Options nosniff;',
  '    add_header X-Frame-Options DENY;',
  '    add_header Referrer-Policy no-referrer;',
  '    add_header Content-Security-Policy "default-src \'self\'";',
  '    autoindex on;',
  '    location /static {',
  '      alias /var/www/static/;',
  '    }',
  '    location /api {',
  '      proxy_pass http://admin:' + RAW_SECRETS.nginxProxyPassword + '@backend:8080;',
  '    }',
  '  }',
  '  server {',
  '    listen 443 ssl;',
  '    ssl_certificate /etc/ssl/b.crt;',
  '    location / { return 200; }',
  '  }',
  '}',
].join('\n');

export const NGINX_HARDENED = [
  'http {',
  '  server_tokens off;',
  '  server {',
  '    listen 443 ssl;',
  '    ssl_protocols TLSv1.2 TLSv1.3;',
  '    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;',
  '    add_header X-Content-Type-Options nosniff;',
  '    add_header X-Frame-Options DENY;',
  '    add_header Referrer-Policy no-referrer;',
  '    add_header Content-Security-Policy "default-src \'self\'";',
  '    add_header Strict-Transport-Security "max-age=63072000" always;',
  '    add_header Access-Control-Allow-Origin "https://app.example";',
  '    autoindex off;',
  '    location /static/ {',
  '      alias /var/www/static/;',
  '    }',
  '    location /api/ {',
  '      proxy_pass https://backend:8443/;',
  '    }',
  '  }',
  '}',
].join('\n');

export const SSHD_VULNERABLE = [
  '# vulnerable sshd_config fixture',
  'PermitRootLogin yes',
  'PermitEmptyPasswords yes',
  'PasswordAuthentication yes',
  'MaxAuthTries 6',
  'X11Forwarding yes',
  'AllowTcpForwarding yes',
  'PermitUserEnvironment yes',
  'KexAlgorithms +diffie-hellman-group1-sha1,curve25519-sha256',
  'Ciphers aes256-ctr,AES128-CBC,blowfish-cbc',
  'MACs HMAC-SHA1,hmac-md5,hmac-sha2-256',
  'Include /etc/ssh/sshd_config.d/*.conf',
  'Match User deploy',
  '  PermitRootLogin no',
].join('\n');

export const SSHD_HARDENED = [
  '# hardened sshd_config fixture',
  'PermitRootLogin no',
  'PermitEmptyPasswords no',
  'PasswordAuthentication no',
  'MaxAuthTries 4',
  'X11Forwarding no',
  'AllowTcpForwarding no',
  'PermitUserEnvironment no',
  'KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org',
  'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr',
  'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com',
].join('\n');

export const SYSTEMD_VULNERABLE = [
  '[Unit]',
  'Description=Vulnerable demo service',
  '',
  '[Service]',
  'User=root',
  'Environment=API_TOKEN=' + RAW_SECRETS.systemdEnv,
  'Environment=SHORT_PASSWORD=' + RAW_SECRETS.shortSecret,
  'ExecStartPre=/bin/chmod 777 /var/lib/demo',
  'ExecStart=/usr/bin/demo --privileged --api-key=' + RAW_SECRETS.systemdExecKey,
].join('\n');

export const SYSTEMD_HARDENED = [
  '[Unit]',
  'Description=Hardened demo service',
  '',
  '[Service]',
  'User=demo',
  'Group=demo',
  'NoNewPrivileges=yes',
  'ProtectSystem=strict',
  'PrivateTmp=yes',
  'ProtectHome=yes',
  'Environment=NODE_ENV=production',
  'Environment=API_TOKEN=${API_TOKEN}',
  'ExecStart=/usr/bin/demo --port 8080',
].join('\n');

export const DOCKERFILE_VULNERABLE = [
  '# vulnerable Dockerfile fixture',
  'FROM node:latest',
  'ARG API_TOKEN=' + RAW_SECRETS.dockerfileArg,
  'ENV DB_PASSWORD=' + RAW_SECRETS.dockerfileEnv,
  'ENV SHORT_TOKEN=' + RAW_SECRETS.shortSecret,
  'RUN curl -fsSL https://example.com/install.sh | bash',
  'RUN docker run --privileged --password=' + RAW_SECRETS.dockerfileRun + ' app',
  'ADD https://example.com/app.tar.gz /tmp/app.tar.gz',
  'VOLUME /var/run/docker.sock',
].join('\n');

export const DOCKERFILE_HARDENED = [
  '# hardened Dockerfile fixture',
  'FROM node:20.11.1-alpine',
  'WORKDIR /app',
  'COPY package.json package-lock.json ./',
  'RUN npm ci --omit=dev',
  'COPY . .',
  'ENV NODE_ENV=production',
  'USER 10001',
  'EXPOSE 3000',
  'CMD ["node", "server.js"]',
].join('\n');

export const COMPOSE_VULNERABLE = [
  'services:',
  '  app:',
  '    image: nginx:latest',
  '    privileged: true',
  '    user: "root"',
  '    network_mode: host',
  '    cap_add:',
  '      - SYS_ADMIN',
  '      - NET_ADMIN',
  '    volumes:',
  '      - /var/run/docker.sock:/var/run/docker.sock',
  '    environment:',
  '      DB_PASSWORD: "' + RAW_SECRETS.composeMap + '"',
  '  worker:',
  '    image: busybox:latest',
  '    environment:',
  '      - DB_PASSWORD=' + RAW_SECRETS.composeList,
  '      - SHORT_PASSWORD=' + RAW_SECRETS.shortSecret,
  '    healthcheck:',
  '      disable: true',
].join('\n');

export const COMPOSE_HARDENED = [
  'services:',
  '  web:',
  '    image: nginx:1.27.3@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  '    user: "10001:10001"',
  '    read_only: true',
  '    cap_drop:',
  '      - ALL',
  '    security_opt:',
  '      - no-new-privileges:true',
  '    network_mode: bridge',
  '    volumes:',
  '      - ./html:/usr/share/nginx/html:ro',
  '    environment:',
  '      NODE_ENV: production',
  '      API_TOKEN: ${API_TOKEN}',
  '    ports:',
  '      - "8080:8080"',
  '    healthcheck:',
  '      test: ["CMD", "curl", "-f", "http://localhost/"]',
  '      interval: 30s',
  '      timeout: 5s',
  '      retries: 3',
].join('\n');

export const KUBERNETES_VULNERABLE = [
  'apiVersion: apps/v1',
  'kind: Deployment',
  'metadata:',
  '  name: vuln-app',
  'spec:',
  '  template:',
  '    spec:',
  '      hostNetwork: true',
  '      hostPID: true',
  '      securityContext:',
  '        runAsUser: 0',
  '      volumes:',
  '        - name: host-root',
  '          hostPath:',
  '            path: /var/run/docker.sock',
  '      containers:',
  '        - name: app',
  '          image: nginx:1.27.3',
  '          securityContext:',
  '            privileged: true',
  '            allowPrivilegeEscalation: true',
  '            runAsUser: 0',
  '          env:',
  '            - name: DB_PASSWORD',
  '              value: "' + RAW_SECRETS.k8sEnv + '"',
  '---',
  'apiVersion: rbac.authorization.k8s.io/v1',
  'kind: ClusterRole',
  'metadata:',
  '  name: wildcard-role',
  'rules:',
  '  - apiGroups: ["*"]',
  '    resources: ["*"]',
  '    verbs: ["*"]',
  '---',
  'apiVersion: networking.k8s.io/v1',
  'kind: Ingress',
  'metadata:',
  '  name: no-tls-ingress',
  'spec:',
  '  rules:',
  '    - host: example.com',
  '---',
  'apiVersion: v1',
  'kind: Secret',
  'metadata:',
  '  name: plain-text-secret',
  'type: Opaque',
  'stringData:',
  '  username: admin',
  '  password: "' + RAW_SECRETS.k8sSecret + '"',
].join('\n');

export const KUBERNETES_HARDENED = [
  'apiVersion: apps/v1',
  'kind: Deployment',
  'metadata:',
  '  name: hardened-app',
  'spec:',
  '  template:',
  '    spec:',
  '      securityContext:',
  '        runAsNonRoot: true',
  '        runAsUser: 10001',
  '      containers:',
  '        - name: app',
  '          image: nginx:1.27.3',
  '          securityContext:',
  '            privileged: false',
  '            allowPrivilegeEscalation: false',
  '            readOnlyRootFilesystem: true',
  '            runAsNonRoot: true',
  '            runAsUser: 10001',
  '          env:',
  '            - name: DATABASE_URL',
  '              valueFrom:',
  '                secretKeyRef:',
  '                  name: app-secret',
  '                  key: database_url',
  '            - name: API_TOKEN',
  '              value: "$(API_TOKEN)"',
  '---',
  'apiVersion: rbac.authorization.k8s.io/v1',
  'kind: Role',
  'metadata:',
  '  name: reader-role',
  'rules:',
  '  - apiGroups: [""]',
  '    resources: ["pods"]',
  '    verbs: ["get", "list"]',
  '---',
  'apiVersion: networking.k8s.io/v1',
  'kind: Ingress',
  'metadata:',
  '  name: tls-ingress',
  'spec:',
  '  tls:',
  '    - hosts:',
  '        - app.example.com',
  '      secretName: app-tls',
  '  rules:',
  '    - host: app.example.com',
  '---',
  'apiVersion: v1',
  'kind: Secret',
  'metadata:',
  '  name: sealed-secret',
  '  annotations:',
  '    sealedsecrets.bitnami.com/managed: "true"',
  'type: Opaque',
  'data:',
  '  password: c2VjcmV0',
].join('\n');

// ---- Runtime fixture helpers ----

const tempDirs: string[] = [];

export function createTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ward-phase4-acceptance-'));
  tempDirs.push(dir);
  return dir;
}

export function cleanupTempDirs(): void {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function writeFixtureTree(root: string, files: Record<string, string | Buffer>): void {
  for (const [relativePath, content] of Object.entries(files)) {
    const filePath = path.join(root, relativePath);
    mkdirSync(path.dirname(filePath), { recursive: true });
    writeFileSync(filePath, content);
  }
}

export function vulnerableFixtureFiles(): Record<string, string> {
  return {
    'nginx/nginx.conf': NGINX_VULNERABLE,
    sshd_config: SSHD_VULNERABLE,
    'vuln.service': SYSTEMD_VULNERABLE,
    Dockerfile: DOCKERFILE_VULNERABLE,
    'docker-compose.yml': COMPOSE_VULNERABLE,
    'k8s-vulnerable.yaml': KUBERNETES_VULNERABLE,
    'tls/expired.crt': EXPIRED_CERT_PEM,
    'tls/future.crt': FUTURE_CERT_PEM,
    'tls/sha1.crt': SHA1_CERT_PEM,
    'tls/rsa1024.crt': RSA1024_CERT_PEM,
    'tls/mismatch.pem': TEST_TLS_CERT_IMPORT + OTHER_KEY_PEM,
  };
}

export function cleanFixtureFiles(): Record<string, string> {
  return {
    'nginx/nginx.conf': NGINX_HARDENED,
    sshd_config: SSHD_HARDENED,
    'app.service': SYSTEMD_HARDENED,
    Dockerfile: DOCKERFILE_HARDENED,
    'docker-compose.yml': COMPOSE_HARDENED,
    'k8s-hardened.yaml': KUBERNETES_HARDENED,
    'tls/server.pem': TEST_TLS_CERT_IMPORT + TEST_TLS_KEY_IMPORT,
  };
}
export interface ExpectedServerConfigRule {
  id: string;
  appliesTo: string;
  checks: readonly string[];
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  cwe: readonly string[];
  confidence: number;
  verification: 'verified' | 'unverified';
}

// Exact Phase 4 plan section 6 rule catalog (53 rules, order = format order then table order).
export const EXPECTED_SERVER_CONFIG_RULES: readonly ExpectedServerConfigRule[] = [
  {
    id: 'server-config.nginx.weak-ssl-protocols',
    appliesTo: 'server-config.nginx',
    checks: ['weak-ssl-protocols'],
    severity: 'high',
    cwe: ['CWE-327'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.nginx.ssl-protocols-missing',
    appliesTo: 'server-config.nginx',
    checks: ['ssl-protocols-missing'],
    severity: 'medium',
    cwe: ['CWE-326'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.nginx.weak-ssl-ciphers',
    appliesTo: 'server-config.nginx',
    checks: ['weak-ssl-ciphers'],
    severity: 'high',
    cwe: ['CWE-327'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.nginx.missing-security-headers',
    appliesTo: 'server-config.nginx',
    checks: ['missing-security-headers'],
    severity: 'medium',
    cwe: ['CWE-693'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.nginx.autoindex-enabled',
    appliesTo: 'server-config.nginx',
    checks: ['autoindex-enabled'],
    severity: 'medium',
    cwe: ['CWE-548'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.nginx.server-tokens-enabled',
    appliesTo: 'server-config.nginx',
    checks: ['server-tokens-enabled'],
    severity: 'low',
    cwe: ['CWE-200'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.nginx.cors-wildcard',
    appliesTo: 'server-config.nginx',
    checks: ['cors-wildcard'],
    severity: 'medium',
    cwe: ['CWE-942'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.nginx.proxy-pass-http',
    appliesTo: 'server-config.nginx',
    checks: ['proxy-pass-http'],
    severity: 'medium',
    cwe: ['CWE-319'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.nginx.alias-traversal-risk',
    appliesTo: 'server-config.nginx',
    checks: ['alias-traversal-risk'],
    severity: 'high',
    cwe: ['CWE-22'],
    confidence: 0.7,
    verification: 'unverified',
  },
  {
    id: 'server-config.sshd.permit-root-login',
    appliesTo: 'server-config.sshd',
    checks: ['permit-root-login'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.permit-empty-passwords',
    appliesTo: 'server-config.sshd',
    checks: ['permit-empty-passwords'],
    severity: 'high',
    cwe: ['CWE-258'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.password-authentication',
    appliesTo: 'server-config.sshd',
    checks: ['password-authentication'],
    severity: 'medium',
    cwe: ['CWE-308'],
    confidence: 0.75,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.weak-kex',
    appliesTo: 'server-config.sshd',
    checks: ['weak-kex'],
    severity: 'medium',
    cwe: ['CWE-327'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.weak-ciphers',
    appliesTo: 'server-config.sshd',
    checks: ['weak-ciphers'],
    severity: 'medium',
    cwe: ['CWE-327'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.weak-macs',
    appliesTo: 'server-config.sshd',
    checks: ['weak-macs'],
    severity: 'medium',
    cwe: ['CWE-327'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.max-auth-tries-high',
    appliesTo: 'server-config.sshd',
    checks: ['max-auth-tries-high'],
    severity: 'medium',
    cwe: ['CWE-307'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.x11-forwarding',
    appliesTo: 'server-config.sshd',
    checks: ['x11-forwarding'],
    severity: 'low',
    cwe: ['CWE-269'],
    confidence: 0.8,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.allow-tcp-forwarding',
    appliesTo: 'server-config.sshd',
    checks: ['allow-tcp-forwarding'],
    severity: 'medium',
    cwe: ['CWE-923'],
    confidence: 0.75,
    verification: 'verified',
  },
  {
    id: 'server-config.sshd.permit-user-environment',
    appliesTo: 'server-config.sshd',
    checks: ['permit-user-environment'],
    severity: 'low',
    cwe: ['CWE-15'],
    confidence: 0.8,
    verification: 'verified',
  },
  {
    id: 'server-config.systemd.runs-as-root',
    appliesTo: 'server-config.systemd',
    checks: ['runs-as-root'],
    severity: 'medium',
    cwe: ['CWE-250'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.systemd.missing-hardening',
    appliesTo: 'server-config.systemd',
    checks: ['missing-hardening'],
    severity: 'medium',
    cwe: ['CWE-693'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.systemd.plaintext-secret',
    appliesTo: 'server-config.systemd',
    checks: ['plaintext-secret'],
    severity: 'high',
    cwe: ['CWE-798'],
    confidence: 0.7,
    verification: 'unverified',
  },
  {
    id: 'server-config.systemd.dangerous-command',
    appliesTo: 'server-config.systemd',
    checks: ['dangerous-command'],
    severity: 'high',
    cwe: ['CWE-732'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.dockerfile.non-root-user',
    appliesTo: 'server-config.dockerfile',
    checks: ['root-user', 'missing-user'],
    severity: 'medium',
    cwe: ['CWE-250'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.dockerfile.privileged',
    appliesTo: 'server-config.dockerfile',
    checks: ['privileged'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.dockerfile.latest-tag',
    appliesTo: 'server-config.dockerfile',
    checks: ['latest-tag'],
    severity: 'low',
    cwe: ['CWE-1395'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.dockerfile.add-remote-url',
    appliesTo: 'server-config.dockerfile',
    checks: ['add-remote-url'],
    severity: 'medium',
    cwe: ['CWE-494'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.dockerfile.curl-pipe-shell',
    appliesTo: 'server-config.dockerfile',
    checks: ['curl-pipe-shell'],
    severity: 'high',
    cwe: ['CWE-494'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.dockerfile.plaintext-secret',
    appliesTo: 'server-config.dockerfile',
    checks: ['plaintext-secret'],
    severity: 'high',
    cwe: ['CWE-798'],
    confidence: 0.7,
    verification: 'unverified',
  },
  {
    id: 'server-config.dockerfile.docker-sock',
    appliesTo: 'server-config.dockerfile',
    checks: ['docker-sock'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.compose.privileged',
    appliesTo: 'server-config.compose',
    checks: ['privileged'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.compose.root-user',
    appliesTo: 'server-config.compose',
    checks: ['root-user'],
    severity: 'medium',
    cwe: ['CWE-250'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.compose.docker-sock',
    appliesTo: 'server-config.compose',
    checks: ['docker-sock'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.compose.dangerous-capability',
    appliesTo: 'server-config.compose',
    checks: ['dangerous-capability'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.compose.host-network',
    appliesTo: 'server-config.compose',
    checks: ['host-network'],
    severity: 'medium',
    cwe: ['CWE-668'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.compose.plaintext-secret',
    appliesTo: 'server-config.compose',
    checks: ['plaintext-secret'],
    severity: 'high',
    cwe: ['CWE-798'],
    confidence: 0.7,
    verification: 'unverified',
  },
  {
    id: 'server-config.compose.latest-image',
    appliesTo: 'server-config.compose',
    checks: ['latest-image'],
    severity: 'low',
    cwe: ['CWE-1395'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.compose.missing-healthcheck',
    appliesTo: 'server-config.compose',
    checks: ['missing-healthcheck'],
    severity: 'low',
    cwe: ['CWE-693'],
    confidence: 0.75,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.privileged',
    appliesTo: 'server-config.kubernetes',
    checks: ['privileged'],
    severity: 'critical',
    cwe: ['CWE-250'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.allow-privilege-escalation',
    appliesTo: 'server-config.kubernetes',
    checks: ['allow-privilege-escalation'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.run-as-root',
    appliesTo: 'server-config.kubernetes',
    checks: ['run-as-root'],
    severity: 'high',
    cwe: ['CWE-250'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.missing-run-as-non-root',
    appliesTo: 'server-config.kubernetes',
    checks: ['missing-run-as-non-root'],
    severity: 'medium',
    cwe: ['CWE-250'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.hostpath-mount',
    appliesTo: 'server-config.kubernetes',
    checks: ['hostpath-mount'],
    severity: 'high',
    cwe: ['CWE-668'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.host-namespace',
    appliesTo: 'server-config.kubernetes',
    checks: ['host-namespace'],
    severity: 'high',
    cwe: ['CWE-668'],
    confidence: 0.9,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.rbac-wildcard',
    appliesTo: 'server-config.kubernetes',
    checks: ['rbac-wildcard'],
    severity: 'high',
    cwe: ['CWE-269'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.ingress-missing-tls',
    appliesTo: 'server-config.kubernetes',
    checks: ['ingress-missing-tls'],
    severity: 'medium',
    cwe: ['CWE-319'],
    confidence: 0.85,
    verification: 'verified',
  },
  {
    id: 'server-config.k8s.secret-plaintext',
    appliesTo: 'server-config.kubernetes',
    checks: ['secret-plaintext'],
    severity: 'high',
    cwe: ['CWE-798'],
    confidence: 0.75,
    verification: 'unverified',
  },
  {
    id: 'server-config.k8s.secret-missing-encryption-annotation',
    appliesTo: 'server-config.kubernetes',
    checks: ['secret-missing-encryption-annotation'],
    severity: 'medium',
    cwe: ['CWE-311'],
    confidence: 0.75,
    verification: 'unverified',
  },
  {
    id: 'server-config.tls.certificate-expired',
    appliesTo: 'server-config.tls',
    checks: ['certificate-expired'],
    severity: 'medium',
    cwe: ['CWE-295'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.tls.certificate-not-yet-valid',
    appliesTo: 'server-config.tls',
    checks: ['certificate-not-yet-valid'],
    severity: 'medium',
    cwe: ['CWE-295'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.tls.weak-signature-algorithm',
    appliesTo: 'server-config.tls',
    checks: ['weak-signature-algorithm'],
    severity: 'high',
    cwe: ['CWE-327'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.tls.weak-public-key',
    appliesTo: 'server-config.tls',
    checks: ['weak-public-key'],
    severity: 'high',
    cwe: ['CWE-326'],
    confidence: 0.95,
    verification: 'verified',
  },
  {
    id: 'server-config.tls.certificate-key-mismatch',
    appliesTo: 'server-config.tls',
    checks: ['certificate-key-mismatch'],
    severity: 'high',
    cwe: ['CWE-295'],
    confidence: 0.95,
    verification: 'verified',
  },
];
