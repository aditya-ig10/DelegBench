"""Exceptions raised by the DelegBench PQC package."""


class PqcError(Exception):
    """Base class for PQC errors."""


class BackendUnavailableError(PqcError):
    """The selected PQC backend or required FIPS mechanism is unavailable."""


class UnknownSuiteError(PqcError, KeyError):
    """Raised when an unknown suite id is requested."""


class KemError(PqcError):
    """Raised for malformed KEM keys, ciphertexts or sealed envelopes."""


class KemDecryptionError(KemError):
    """Raised when a sealed envelope cannot be authenticated or decrypted."""
