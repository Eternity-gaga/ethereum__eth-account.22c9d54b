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


def seed_from_mnemonic(words: str, passphrase: str) ->bytes:
    """Convert a mnemonic phrase and passphrase into a seed for deterministic wallet generation.
    
    Args:
        words: The mnemonic phrase as a string of words separated by spaces
        passphrase: An optional passphrase to strengthen the seed generation
    
    Returns:
        The generated seed as bytes
    """
    # First validate the mnemonic words
    if not words:
        raise ValidationError("Mnemonic words cannot be empty")
    
    word_list = words.split()
    if len(word_list) not in [12, 15, 18, 21, 24]:
        raise ValidationError("Mnemonic must be 12, 15, 18, 21, or 24 words long")
    
    # Normalize the passphrase (empty string is valid)
    if passphrase is None:
        passphrase = ""
    
    # Convert to UTF-8 NFKD normalized strings
    normalized_mnemonic = Mnemonic.normalize_string(words)
    normalized_passphrase = Mnemonic.normalize_string(passphrase)
    
    # Generate the seed using PBKDF2 with HMAC-SHA512
    seed = Mnemonic.to_seed(normalized_mnemonic, normalized_passphrase)
    
    return seed


def key_from_seed(seed: bytes, account_path: str) -> bytes:
    return HDPath(account_path).derive(seed)
