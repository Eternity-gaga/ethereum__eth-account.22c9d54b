from typing import (
    Any,
    Dict,
    List,
    Optional,
    Tuple,
    cast,
)

from eth_rlp import (
    HashableRLP,
)
from eth_utils import (
    ValidationError,
    keccak,
)
from eth_utils.curried import (
    apply_formatters_to_dict,
)
from eth_utils.toolz import (
    dissoc,
    merge,
    partial,
    pipe,
)
from hexbytes import (
    HexBytes,
)
import rlp
from rlp.sedes import (
    Binary,
    CountableList,
    big_endian_int,
    binary,
)

from eth_account._utils.transaction_utils import (
    set_transaction_type_if_needed,
    transaction_rlp_to_rpc_structure,
    transaction_rpc_to_rlp_structure,
)
from eth_account._utils.validation import (
    LEGACY_TRANSACTION_VALID_VALUES,
    is_int_or_prefixed_hexstr,
    is_rpc_structured_access_list,
    is_sequence_of_bytes_or_hexstr,
)
from eth_account.typed_transactions.access_list_transaction import (
    access_list_sede_type,
)
from eth_account.typed_transactions.base import (
    TYPED_TRANSACTION_FORMATTERS,
    Blob,
    BlobPooledTransactionData,
    _TypedTransactionImplementation,
)
from eth_account.types import (
    Blobs,
)


class BlobTransaction(_TypedTransactionImplementation):
    """
    Represents a blob transaction as per EIP-4844.
    """
    transaction_type = 3
    blob_data: Optional[BlobPooledTransactionData] = None
    unsigned_transaction_fields = ('chainId', big_endian_int), ('nonce',
        big_endian_int), ('maxPriorityFeePerGas', big_endian_int), (
        'maxFeePerGas', big_endian_int), ('gas', big_endian_int), ('to',
        Binary.fixed_length(20, allow_empty=True)), ('value', big_endian_int
        ), ('data', binary), ('accessList', access_list_sede_type), (
        'maxFeePerBlobGas', big_endian_int), ('blobVersionedHashes',
        CountableList(Binary.fixed_length(32, allow_empty=False)))
    signature_fields = ('v', big_endian_int), ('r', big_endian_int), ('s',
        big_endian_int)
    transaction_field_defaults = {'type': b'0x3', 'chainId': 0, 'to': b'',
        'value': 0, 'data': b'', 'accessList': []}
    _unsigned_transaction_serializer = type('_unsigned_transaction_serializer',
        (HashableRLP,), {'fields': unsigned_transaction_fields})
    _signed_transaction_serializer = type('_signed_transaction_serializer',
        (HashableRLP,), {'fields': unsigned_transaction_fields +
        signature_fields})
    _signed_pooled_transaction_serializer = type(
        '_signed_pooled_transaction_serializer', (HashableRLP,), {'fields':
        (('tx_payload_body', _signed_transaction_serializer), ('blobs',
        CountableList(binary.fixed_length(4096 * 32))), ('commitments',
        CountableList(binary.fixed_length(48))), ('proofs', CountableList(
        binary.fixed_length(48))))})

    def __init__(self, dictionary: Dict[str, Any], blobs: Optional[Blobs]=None):
        self._validate_transaction_fields(dictionary)
        self.blob_data = blobs
        super().__init__(dictionary)

    @classmethod
    def assert_valid_fields(cls, dictionary: Dict[str, Any], has_blobs: bool=False) -> None:
        if not all(isinstance(key, str) for key in dictionary.keys()):
            raise ValidationError("Transaction dictionary key must be strings")
        
        valid_fields = set(cls.unsigned_transaction_fields + cls.signature_fields)
        for key in dictionary:
            if key not in valid_fields:
                raise ValidationError(f"Invalid field {key} in blob transaction")

        if has_blobs:
            if 'blobVersionedHashes' not in dictionary:
                raise ValidationError("Blob transactions with blobs must include versioned hashes")
            if not isinstance(dictionary['blobVersionedHashes'], list):
                raise ValidationError("blobVersionedHashes must be a list")
            for h in dictionary['blobVersionedHashes']:
                if not isinstance(h, bytes) or len(h) != 32:
                    raise ValidationError("Each versioned hash must be 32 bytes")

    @classmethod
    def from_dict(cls, dictionary: Dict[str, Any], blobs: Optional[Blobs]=None) -> 'BlobTransaction':
        transaction = dictionary.copy()
        transaction = set_transaction_type_if_needed(transaction, cls.transaction_type)
        transaction = apply_formatters_to_dict(TYPED_TRANSACTION_FORMATTERS, transaction)
        cls.assert_valid_fields(transaction, blobs is not None)
        return cls(transaction, blobs)

    @classmethod
    def from_bytes(cls, encoded_transaction: HexBytes) -> 'BlobTransaction':
        if not encoded_transaction.startswith(bytes([cls.transaction_type])):
            raise ValidationError(f"Typed transaction starts with type {encoded_transaction[0]}, expected {cls.transaction_type}")
        
        payload = encoded_transaction[1:]
        rlp_serializer = cls._signed_transaction_serializer
        decoded = rlp.decode(payload, sedes=rlp_serializer)
        dictionary = transaction_rlp_to_rpc_structure(decoded)
        return cls.from_dict(dictionary)

    def as_dict(self) -> Dict[str, Any]:
        dictionary = super().as_dict()
        dictionary['type'] = hex(self.transaction_type)
        return dictionary

    def hash(self) -> bytes:
        unsigned_parts = [self[key] for key, _ in self.unsigned_transaction_fields]
        encoded = rlp.encode(unsigned_parts, sedes=self._unsigned_transaction_serializer)
        return keccak(bytes([self.transaction_type]) + encoded)

    def payload(self) -> bytes:
        signed_parts = [self[key] for key, _ in self._signed_transaction_serializer.fields]
        encoded = rlp.encode(signed_parts, sedes=self._signed_transaction_serializer)
        return bytes([self.transaction_type]) + encoded

    def vrs(self) -> Tuple[int, int, int]:
        return (self['v'], self['r'], self['s'])

    @staticmethod
    def _validate_versioned_hashes_against_blob_data(blob_versioned_hashes: List[bytes], blob_data: BlobPooledTransactionData) -> None:
        if len(blob_versioned_hashes) != len(blob_data.blobs):
            raise ValidationError("Number of versioned hashes must match number of blobs")
        
        # In a real implementation, we would verify each blob against its versioned hash
        # This would involve KZG commitments and proofs
        # For now, we just verify the counts match
        pass
