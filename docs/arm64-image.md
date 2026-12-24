# Historical ARM64 image candidate

The OpenSSL-specific ARM64 image and its build, diagnostic, and validation
scripts were removed from the backend-free pivot. There is no replacement
image. The original [image instructions](https://github.com/reinaldoborges/tls-test/blob/116c63fe6ed13c8df6d67e0524c9beca5992cb95/docs/arm64-image.md)
and [source tree](https://github.com/reinaldoborges/tls-test/tree/116c63fe6ed13c8df6d67e0524c9beca5992cb95)
are preserved at the pre-pivot revision.

The [historical candidate evidence](evidence/issue-52-arm64-image.md) does not
validate a pivot image or establish release readiness. The existing
target-specific gates remain blocked pending explicit reassessment; see the
[release matrix](evidence/issue-67-release-matrix.md).
