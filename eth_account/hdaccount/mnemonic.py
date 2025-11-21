# Originally from: https://github.com/trezor/python-mnemonic
#
# Copyright (c) 2013 Pavol Rusnak
# Copyright (c) 2017 mruddy
#
# Permission is hereby granted, free of charge, to any person obtaining a copy of
# this software and associated documentation files (the "Software"), to deal in
# the Software without restriction, including without limitation the rights to
# use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
# of the Software, and to permit persons to whom the Software is furnished to do
# so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
# WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#
import os
from pathlib import (
    Path,
)
import secrets
from typing import (
    Dict,
    List,
    Union,
)
import warnings

from bitarray import (
    bitarray,
)
from bitarray.util import (
    ba2int,
    int2ba,
)
from eth_utils import (
    ValidationError,
)

from eth_account.types import (
    Language,
)

from ._utils import (
    normalize_string,
    pbkdf2_hmac_sha512,
    sha256,
)

VALID_ENTROPY_SIZES = [16, 20, 24, 28, 32]
VALID_WORD_COUNTS = [12, 15, 18, 21, 24]
WORDLIST_DIR = Path(__file__).parent / "wordlist"
WORDLIST_LEN = 2048

_cached_wordlists: Dict[str, List[str]] = dict()


def get_wordlist(language: str) -> List[str]:
    if language in _cached_wordlists.keys():
        return _cached_wordlists[language]
    with open(WORDLIST_DIR / f"{language}.txt", encoding="utf-8") as f:
        wordlist = [w.strip() for w in f.readlines()]
    if len(wordlist) != WORDLIST_LEN:
        raise ValidationError(
            f"Wordlist should contain {WORDLIST_LEN} words, "
            f"but it contains {len(wordlist)} words."
        )
    _cached_wordlists[language] = wordlist
    return wordlist


class Mnemonic:
    """
    Creates and validates BIP39 mnemonics.

    .. doctest:: python

        >>> from eth_account.hdaccount import Language, Mnemonic

        >>> # Create a new Mnemonic instance with Czech language
        >>> cz_mnemonic = Mnemonic(Language.CZECH)

        >>> # English is the default language
        >>> en_mnemonic = Mnemonic()

        >>> # List available languages
        >>> available_languages = Mnemonic.list_languages()
        >>> print(available_languages)
        ['chinese_simplified', 'chinese_traditional', 'czech', 'english', 'french', 'italian', 'japanese', 'korean', 'spanish']

        >>> # List available enumerated languages
        >>> available_languages = Mnemonic.list_languages_enum()
        >>> print(available_languages)
        [<Language.CHINESE_SIMPLIFIED: 'chinese_simplified'>, <Language.CHINESE_TRADITIONAL: 'chinese_traditional'>, <Language.CZECH: 'czech'>, <Language.ENGLISH: 'english'>, <Language.FRENCH: 'french'>, <Language.ITALIAN: 'italian'>, <Language.JAPANESE: 'japanese'>, <Language.KOREAN: 'korean'>, <Language.SPANISH: 'spanish'>]

        >>> # Generate a new mnemonic phrase
        >>> mnemonic_phrase = en_mnemonic.generate()
        >>> print(mnemonic_phrase) # doctest: +SKIP
        'cabin raise oven oven knock fantasy flock letter click empty skate volcano'

        >>> # Validate a mnemonic phrase
        >>> is_valid = en_mnemonic.is_mnemonic_valid(mnemonic_phrase)
        >>> print(is_valid)
        True

        >>> # Convert mnemonic phrase to seed
        >>> seed = en_mnemonic.to_seed(mnemonic_phrase, passphrase="optional passphrase")
        >>> print(seed) # doctest: +SKIP
        b'\\x97ii\\x07\\x12\\xf0$\\x81\\x98\\xb6?\\x07\\x08t7\\x18d\\x87\\xe1\\x7f\\xbe\\xbaL\\xb4i%\\xeb\\x12\\xce\\xe2h\\x1c\\xb2\\x19\\x13\\xfb9wtoV\\x9c\\xb8\\xdf;5\\xba4X\\xa3\\xd6b`|\\xdc\\xb1\\x10\\xb0\\xeeS\\x86\\x95\\xd75'
    """

    def __init__(self, raw_language: Union[Language, str] = Language.ENGLISH):
        if isinstance(raw_language, Language):
            self.language = raw_language.value
        else:
            self.language = raw_language
        self.wordlist = get_wordlist(self.language)

    @staticmethod
    def list_languages() -> List[str]:
        """
        Returns a list of languages available for the seed phrase
        """
        return [f.stem for f in WORDLIST_DIR.glob("*.txt")]

    @staticmethod
    def list_languages_enum() -> List[Language]:
        """
        Returns a list of Language objects available for the seed phrase
        """
        return list(Language)

    @classmethod
    def detect_language(cls, raw_mnemonic: str) -> Language:
        mnemonic = normalize_string(raw_mnemonic).split()
        for lang in cls.list_languages():
            wordlist = get_wordlist(lang)
            if all(word in wordlist for word in mnemonic):
                return Language(lang)
        raise ValidationError("Language not detected")

    def generate(self, num_words: int = 12) -> str:
        """
        Generate a new mnemonic with the specified number of words.
        """
        if num_words not in VALID_WORD_COUNTS:
            raise ValidationError(
                f"Number of words must be one of: {VALID_WORD_COUNTS}"
            )
        entropy_bits = num_words * 11 - (num_words // 3)
        entropy = secrets.token_bytes(entropy_bits // 8)
        return self.to_mnemonic(entropy)

    def to_mnemonic(self, entropy: bytes) -> str:
        if len(entropy) not in VALID_ENTROPY_SIZES:
            raise ValidationError(
                f"Entropy length must be one of: {VALID_ENTROPY_SIZES}"
            )
        
        entropy_bits = bitarray()
        entropy_bits.frombytes(entropy)
        checksum_bits = self._get_checksum_bits(entropy)
        bits = entropy_bits + checksum_bits
        
        mnemonic = []
        for i in range(len(bits) // 11):
            index = ba2int(bits[i*11 : (i+1)*11])
            mnemonic.append(self.wordlist[index])
        return " ".join(mnemonic)

    def _get_checksum_bits(self, entropy: bytes) -> bitarray:
        entropy_hash = sha256(entropy)
        entropy_hash_bits = bitarray()
        entropy_hash_bits.frombytes(entropy_hash)
        checksum_length = len(entropy) * 8 // 32
        return entropy_hash_bits[:checksum_length]

    def is_mnemonic_valid(self, mnemonic: str) -> bool:
        """
        Checks if mnemonic is valid

        :param str mnemonic: Mnemonic string
        """
        try:
            mnemonic = normalize_string(mnemonic)
            if not mnemonic:
                return False
            
            words = mnemonic.split()
            word_count = len(words)
            if word_count not in VALID_WORD_COUNTS:
                return False
            
            # Check all words are in wordlist
            if not all(word in self.wordlist for word in words):
                return False
            
            # Verify checksum
            entropy = self._mnemonic_to_entropy(mnemonic)
            return True
            
        except (ValidationError, ValueError):
            return False

    def _mnemonic_to_entropy(self, mnemonic: str) -> bytes:
        words = normalize_string(mnemonic).split()
        if len(words) not in VALID_WORD_COUNTS:
            raise ValidationError(
                f"Number of words must be one of: {VALID_WORD_COUNTS}"
            )
        
        bits = bitarray()
        for word in words:
            try:
                index = self.wordlist.index(word)
            except ValueError:
                raise ValidationError(f"Word '{word}' not in wordlist")
            bits.extend(int2ba(index, length=11))
        
        checksum_length = len(words) // 3
        entropy_length = len(bits) - checksum_length
        
        entropy_bits = bits[:entropy_length]
        checksum_bits = bits[entropy_length:]
        
        entropy_bytes = entropy_bits.tobytes()
        new_checksum = self._get_checksum_bits(entropy_bytes)
        
        if new_checksum != checksum_bits:
            raise ValidationError("Invalid checksum")
        
        return entropy_bytes

    def expand_word(self, prefix: str) -> str:
        prefix = normalize_string(prefix)
        matches = [word for word in self.wordlist if word.startswith(prefix)]
        if len(matches) != 1:
            raise ValidationError(
                f"Prefix '{prefix}' matches {len(matches)} words"
            )
        return matches[0]

    def expand(self, mnemonic: str) -> str:
        words = normalize_string(mnemonic).split()
        return " ".join(self.expand_word(word) for word in words)

    @classmethod
    def to_seed(cls, checked_mnemonic: str, passphrase: str = '') -> bytes:
        """
        :param str checked_mnemonic: Must be a correct, fully-expanded BIP39 seed phrase
        :param str passphrase: Encryption passphrase used to secure the mnemonic
        :returns bytes: 64 bytes of raw seed material from PRNG
        """
        mnemonic = normalize_string(checked_mnemonic)
        passphrase = "mnemonic" + normalize_string(passphrase)
        return pbkdf2_hmac_sha512(
            password=mnemonic.encode("utf-8"),
            salt=passphrase.encode("utf-8"),
            iterations=2048,
            dklen=64
        )
