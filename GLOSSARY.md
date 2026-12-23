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

**Explicit offer**:
The exact set of TLS parameters a test is allowed to offer, rather than a preference ordering or a backend-selected default.

**Default offer**:
The TLS parameters selected by a backend when the test does not specify an explicit offer; it does not by itself establish exhaustive server capability.

**Capability matrix**:
A description of which TLS offer categories each backend can execute for each test type, including local limitations and required policy conditions.
