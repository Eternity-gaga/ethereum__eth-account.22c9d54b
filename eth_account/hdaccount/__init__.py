from typing import (
    Union,
)
import warnings

from eth_utils import (
    ValidationError,
)

from eth_account.types import (
    Language,
)

from .deterministic import (
    HDPath,
)
from .mnemonic import (
    Mnemonic,
)

ETHEREUM_DEFAULT_PATH = "m/44'/60'/0'/0/0"


def generate_mnemonic(num_words: int, lang: Union[Language, str]) -> str:
    return Mnemonic(lang).generate(num_words)


def seed_from_mnemonic(words: str, passphrase: str) -> bytes:
    lang = Mnemonic.detect_language(words)
    expanded_words = Mnemonic(lang).expand(words)
    if not Mnemonic(lang).is_mnemonic_valid(expanded_words):
        raise ValidationError(
            f"Provided words: '{expanded_words}', are not a "
            "valid BIP39 mnemonic phrase!"
        )
    return Mnemonic.to_seed(expanded_words, passphrase)


def key_from_seed(seed: bytes, account_path: str) ->bytes:
    """Derive a private key from a seed using the specified BIP32 path.
    
    Args:
        seed: The BIP39 seed bytes
        account_path: The BIP32 derivation path (e.g. "m/44'/60'/0'/0/0")
    
    Returns:
        The derived private key as bytes
    """
    path = HDPath.parse(account_path)
    return path.derive_from_seed(seed)
