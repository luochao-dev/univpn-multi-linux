"""Credential-free certificate inspection and allowlisted failure details."""
import hashlib
import socket
import ssl

from .vendor.gateway.certificate_policy import CertificatePolicyError, verify_gateway


def inspect_gateway_certificate(gateway, port, timeout=8):
    """Observe a leaf for a user decision; this does NOT establish trust.

    No HTTP, VPN authentication or application payload is sent. Only an explicit
    later approval may save the observed digest in a connection profile.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((gateway, port), timeout=timeout) as connection:
        with context.wrap_socket(connection, server_hostname=gateway) as peer:
            leaf = peer.getpeercert(binary_form=True)
            if not isinstance(leaf, bytes) or not leaf:
                raise ValueError('missing certificate')
            return hashlib.sha256(leaf).hexdigest()


ERRORS = frozenset({
    'certificate_verification_failed', 'authentication_session_expired',
    'authentication_rejected', 'tunnel_start_rejected', 'first_connect_rejected',
    'link_selection_rejected', 'native_authentication_failed',
    'authentication_cancelled', 'operation_failed', 'engine_unavailable',
})
TLS_REASONS = frozenset({'untrusted_chain', 'expired', 'hostname_mismatch',
                         'certificate_invalid', 'dns_failed', 'timeout',
                         'connection_refused', 'connection_failed', 'policy_failed'})


def clean_failure(status):
    """Never save arbitrary exception text, native payloads or authentication IDs."""
    if not isinstance(status, dict) or status.get('error') not in ERRORS:
        return None
    result = {'error': status['error']}
    detail = status.get('certificate_diagnostic')
    if isinstance(detail, dict) and detail.get('reason') in TLS_REASONS:
        result['certificate_diagnostic'] = {'reason': detail['reason']}
        code = detail.get('verify_code')
        if type(code) is int and 0 <= code <= 1000:
            result['certificate_diagnostic']['verify_code'] = code
    return result


class CertificateDiagnostics:
    def __init__(self):
        self.failure = None

    def verify(self, *args, **kwargs):
        self.failure = None
        try:
            return verify_gateway(*args, **kwargs)
        except CertificatePolicyError as exc:
            # The upstream wrapper suppresses display of its SSL exception, but
            # retains __context__. Extract only known codes, never its raw text.
            cause = exc.__context__
            detail = {'reason': 'policy_failed'}
            if isinstance(cause, ssl.SSLCertVerificationError):
                code = cause.verify_code
                reason = {18: 'untrusted_chain', 19: 'untrusted_chain',
                          20: 'untrusted_chain', 21: 'untrusted_chain',
                          10: 'expired', 62: 'hostname_mismatch',
                          64: 'hostname_mismatch'}.get(code, 'certificate_invalid')
                detail = {'reason': reason, 'verify_code': code}
            elif isinstance(cause, socket.gaierror):
                detail = {'reason': 'dns_failed'}
            elif isinstance(cause, TimeoutError):
                detail = {'reason': 'timeout'}
            elif isinstance(cause, ConnectionRefusedError):
                detail = {'reason': 'connection_refused'}
            elif isinstance(cause, OSError):
                detail = {'reason': 'connection_failed'}
            self.failure = detail
            raise
