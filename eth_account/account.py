from collections.abc import (
    Mapping,
)
import json
import os
from typing import (
    Any,
    Dict,
    Optional,
    Tuple,
    TypeVar,
    Union,
    cast,
)

from eth_keyfile import (
    create_keyfile_json,
    decode_keyfile_json,
)
from eth_keyfile.keyfile import (
    KDFType,
)
from eth_keys import (
    KeyAPI,
    keys,
)
from eth_keys.backends import (
    CoinCurveECCBackend,
    NativeECCBackend,
)
from eth_keys.datatypes import (
    PrivateKey,
)
from eth_keys.exceptions import (
    ValidationError,
)
from eth_typing import (
    ChecksumAddress,
    Hash32,
    HexStr,
)
from eth_utils.curried import (
    combomethod,
    hexstr_if_str,
    is_dict,
    keccak,
    text_if_str,
    to_bytes,
    to_int,
)
from eth_utils.toolz import (
    dissoc,
)
from hexbytes import (
    HexBytes,
)

from eth_account._utils.legacy_transactions import (
    Transaction,
    vrs_from,
)
from eth_account._utils.signing import (
    hash_of_signed_transaction,
    sign_message_hash,
    sign_transaction_dict,
    to_standard_signature_bytes,
    to_standard_v,
)
from eth_account._utils.validation import (
    validate_and_set_default_kdf,
)
from eth_account.account_local_actions import (
    AccountLocalActions,
)
from eth_account.datastructures import (
    SignedMessage,
    SignedTransaction,
)
from eth_account.hdaccount import (
    ETHEREUM_DEFAULT_PATH,
    generate_mnemonic,
    key_from_seed,
    seed_from_mnemonic,
)
from eth_account.messages import (
    SignableMessage,
    _hash_eip191_message,
    encode_typed_data,
)
from eth_account.signers.local import (
    LocalAccount,
)
from eth_account.typed_transactions import (
    TypedTransaction,
)
from eth_account.types import (
    Blobs,
    Language,
    PrivateKeyType,
    TransactionDictType,
)

VRS = TypeVar("VRS", bytes, HexStr, int)


class Account(AccountLocalActions):
    """
    The primary entry point for working with Ethereum private keys.

    It does **not** require a connection to an Ethereum node.
    """
    _keys = keys
    _use_unaudited_hdwallet_features = False
    _default_kdf: KDFType = validate_and_set_default_kdf()

    @classmethod
    def enable_unaudited_hdwallet_features(cls) -> None:
        cls._use_unaudited_hdwallet_features = True

    @combomethod
    def create(self, extra_entropy: Union[str, bytes, int] = '') -> LocalAccount:
        extra_key_bytes = text_if_str(to_bytes, extra_entropy)
        key_bytes = keccak(os.urandom(32) + extra_key_bytes)
        return self.from_key(key_bytes)

    @staticmethod
    def decrypt(keyfile_json: Union[str, Dict[str, Any]], password: str) -> HexBytes:
        if isinstance(keyfile_json, str):
            keyfile = json.loads(keyfile_json)
        else:
            keyfile = keyfile_json
        password_bytes = text_if_str(to_bytes, password)
        return HexBytes(decode_keyfile_json(keyfile, password_bytes))

    @classmethod
    def encrypt(cls, private_key: PrivateKeyType, password: str, kdf: Optional[KDFType] = None,
               iterations: Optional[int] = None) -> Dict[str, Any]:
        password_bytes = text_if_str(to_bytes, password)
        if kdf is None:
            kdf = cls._default_kdf
        key_bytes = HexBytes(private_key)
        return create_keyfile_json(key_bytes, password_bytes, kdf=kdf, iterations=iterations)

    @combomethod
    def from_key(self, private_key: PrivateKeyType) -> LocalAccount:
        key = self._parse_private_key(private_key)
        return LocalAccount(key, self)

    @combomethod
    def from_mnemonic(self, mnemonic: str, passphrase: str = '',
                     account_path: str = ETHEREUM_DEFAULT_PATH) -> LocalAccount:
        if not self._use_unaudited_hdwallet_features:
            raise ValueError(
                "This feature requires the use of unaudited HD wallet features. "
                "Please enable them by running: Account.enable_unaudited_hdwallet_features()"
            )
        seed = seed_from_mnemonic(mnemonic, passphrase)
        private_key = key_from_seed(seed, account_path)
        return self.from_key(private_key)

    @combomethod
    def create_with_mnemonic(self, passphrase: str = '', num_words: int = 12,
                            language: Union[Language, str] = Language.ENGLISH,
                            account_path: str = ETHEREUM_DEFAULT_PATH) -> Tuple[LocalAccount, str]:
        if not self._use_unaudited_hdwallet_features:
            raise ValueError(
                "This feature requires the use of unaudited HD wallet features. "
                "Please enable them by running: Account.enable_unaudited_hdwallet_features()"
            )
        mnemonic = generate_mnemonic(num_words, language)
        account = self.from_mnemonic(mnemonic, passphrase, account_path)
        return account, mnemonic

    @combomethod
    def recover_message(self, signable_message: SignableMessage,
                       vrs: Optional[Tuple[VRS, VRS, VRS]] = None,
                       signature: Optional[bytes] = None) -> ChecksumAddress:
        message_hash = _hash_eip191_message(signable_message)
        return self._recover_hash(message_hash, vrs, signature)

    @combomethod
    def _recover_hash(self, message_hash: Hash32,
                     vrs: Optional[Tuple[VRS, VRS, VRS]] = None,
                     signature: Optional[bytes] = None) -> ChecksumAddress:
        if vrs is not None and signature is not None:
            raise ValueError("You must specify exactly one of: vrs or signature")
        elif vrs is not None:
            v, r, s = vrs
            signature_obj = self._keys.Signature(vrs=vrs_from((v, r, s)))
        elif signature is not None:
            signature_bytes = HexBytes(signature)
            signature_obj = self._keys.Signature(signature_bytes=signature_bytes)
        else:
            raise ValueError("You must specify exactly one of: vrs or signature")

        pubkey = signature_obj.recover_public_key_from_msg_hash(message_hash)
        return pubkey.to_checksum_address()

    @combomethod
    def recover_transaction(self, serialized_transaction: Union[HexStr, bytes, int]) -> ChecksumAddress:
        txn_bytes = HexBytes(serialized_transaction)
        txn = Transaction.from_bytes(txn_bytes)
        return txn.sender

    def set_key_backend(self, backend: Union[CoinCurveECCBackend, NativeECCBackend]) -> None:
        self._keys = KeyAPI(backend)

    @combomethod
    def sign_message(self, signable_message: SignableMessage,
                    private_key: PrivateKeyType) -> SignedMessage:
        message_hash = _hash_eip191_message(signable_message)
        return self._sign_hash(message_hash, private_key)

    @combomethod
    def unsafe_sign_hash(self, message_hash: Union[HexStr, bytes, int],
                        private_key: PrivateKeyType) -> SignedMessage:
        msg_hash_bytes = HexBytes(message_hash)
        if len(msg_hash_bytes) != 32:
            raise ValueError("Message hash must be 32 bytes")
        return self._sign_hash(msg_hash_bytes, private_key)

    @combomethod
    def _sign_hash(self, message_hash: Hash32,
                  private_key: PrivateKeyType) -> SignedMessage:
        key = self._parse_private_key(private_key)
        (v, r, s, eth_signature_bytes) = sign_message_hash(key, message_hash)
        return SignedMessage(
            message_hash=message_hash,
            r=r,
            s=s,
            v=v,
            signature=eth_signature_bytes
        )

    @combomethod
    def sign_transaction(self, transaction_dict: TransactionDictType,
                        private_key: PrivateKeyType,
                        blobs: Optional[Blobs] = None) -> SignedTransaction:
        key = self._parse_private_key(private_key)
        if blobs is not None:
            blobs = [HexBytes(blob) for blob in blobs]
        return sign_transaction_dict(key, transaction_dict, blobs)

    @combomethod
    def _parse_private_key(self, key: PrivateKeyType) -> PrivateKey:
        if isinstance(key, self._keys.PrivateKey):
            return key
        try:
            key_bytes = hexstr_if_str(to_bytes, key)
            return self._keys.PrivateKey(key_bytes)
        except ValidationError as original_exception:
            raise ValueError(
                "The private key must be exactly 32 bytes long, instead of "
                f"{len(key_bytes)} bytes."
            ) from original_exception

    @combomethod
    def sign_typed_data(self, private_key: PrivateKeyType,
                       domain_data: Optional[Dict[str, Any]] = None,
                       message_types: Optional[Dict[str, Any]] = None,
                       message_data: Optional[Dict[str, Any]] = None,
                       full_message: Optional[Dict[str, Any]] = None) -> SignedMessage:
        key = self._parse_private_key(private_key)
        if full_message is not None:
            if domain_data is not None or message_types is not None or message_data is not None:
                raise ValueError("If you provide full_message, you cannot provide domain_data, message_types, or message_data")
            message_hash = encode_typed_data(full_message=full_message)
        else:
            if domain_data is None or message_types is None or message_data is None:
                raise ValueError("You must provide either full_message or all three of domain_data, message_types, and message_data")
            message_hash = encode_typed_data(domain_data=domain_data,
                                           message_types=message_types,
                                           message_data=message_data)
        return self._sign_hash(message_hash, key)
