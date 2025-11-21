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
    """Generate a BIP39 mnemonic phrase with the specified number of words and language.
    
    Args:
        num_words: Number of words in the mnemonic (typically 12, 15, 18, 21, or 24)
        lang: Language to use for the mnemonic (either Language enum or string)
    
    Returns:
        The generated mnemonic phrase as a string
    """
    if isinstance(lang, str):
        lang = Language(lang.lower())
    
    if num_words not in (12, 15, 18, 21, 24):
        warnings.warn(
            f"Non-standard number of words: {num_words}. "
            "Standard BIP39 mnemonics use 12, 15, 18, 21 or 24 words.",
            UserWarning
        )
    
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


def key_from_seed(seed: bytes, account_path: str) -> bytes:
    return HDPath(account_path).derive(seed)
