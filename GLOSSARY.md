# TLS testing

The language used to describe testing HTTPS servers and their TLS connections.

## Language

**HTTPS test**:
An attempt to make one HTTPS GET request and observe its connection and HTTP outcome.

**Hybrid key exchange**:
A key exchange that combines classical and post-quantum mechanisms; it does not imply a hybrid certificate signature.

**Negotiated connection details**:
The TLS parameters selected for a particular connection.

**Server capability discovery**:
Determining which TLS parameters a server supports across tests, distinct from the parameters negotiated in any single connection.

**Test configuration**:
A reusable set of inputs for an HTTPS test or server capability discovery.

**Test report**:
A record of the outcome of an HTTPS test or server capability discovery, including unsuccessful or incomplete outcomes.
