from typing import (
    Any,
    Dict,
    Optional,
    Tuple,
    cast,
)

from eth_rlp import (
    HashableRLP,
)
from eth_utils import (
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
    BigEndianInt,
    Binary,
    CountableList,
    List as ListSedesClass,
    big_endian_int,
    binary,
)

from eth_account._utils.transaction_utils import (
    transaction_rlp_to_rpc_structure,
    transaction_rpc_to_rlp_structure,
)
from eth_account._utils.validation import (
    LEGACY_TRANSACTION_VALID_VALUES,
    is_int_or_prefixed_hexstr,
    is_rpc_structured_access_list,
)
from eth_account.types import (
    Blobs,
)

from .base import (
    TYPED_TRANSACTION_FORMATTERS,
    _TypedTransactionImplementation,
)

# Define typed transaction common sedes.
# [[{20 bytes}, [{32 bytes}...]]...], where ... means
# “zero or more of the thing to the left”.
access_list_sede_type = CountableList(
    ListSedesClass(
        [
            Binary.fixed_length(20, allow_empty=False),
            CountableList(BigEndianInt(32)),
        ]
    ),
)


class AccessListTransaction(_TypedTransactionImplementation):
    """
    Represents an access list transaction per EIP-2930.
    """
    transaction_type = 1
    unsigned_transaction_fields = ('chainId', big_endian_int), ('nonce',
        big_endian_int), ('gasPrice', big_endian_int), ('gas', big_endian_int
        ), ('to', Binary.fixed_length(20, allow_empty=True)), ('value',
        big_endian_int), ('data', binary), ('accessList', access_list_sede_type
        )
    signature_fields = ('v', big_endian_int), ('r', big_endian_int), ('s',
        big_endian_int)
    transaction_field_defaults = {'type': b'0x1', 'chainId': 0, 'to': b'',
        'value': 0, 'data': b'', 'accessList': []}
    _unsigned_transaction_serializer = type('_unsigned_transaction_serializer',
        (HashableRLP,), {'fields': unsigned_transaction_fields})
    _signed_transaction_serializer = type('_signed_transaction_serializer',
        (HashableRLP,), {'fields': unsigned_transaction_fields +
        signature_fields})

    def __init__(self, dictionary: Dict[str, Any]):
        self._dict = merge(self.transaction_field_defaults, dictionary)

    @classmethod
    def assert_valid_fields(cls, dictionary: Dict[str, Any]) -> None:
        for field in cls.unsigned_transaction_fields:
            field_name = field[0]
            if field_name not in dictionary:
                continue
            if field_name == 'accessList':
                if not is_rpc_structured_access_list(dictionary[field_name]):
                    raise ValueError(f"Invalid access list format for field {field_name}")
            elif not is_int_or_prefixed_hexstr(dictionary[field_name]):
                raise ValueError(f"Invalid format for field {field_name}")

    @classmethod
    def from_dict(cls, dictionary: Dict[str, Any], blobs: Optional[Blobs]=None
        ) -> 'AccessListTransaction':
        cls.assert_valid_fields(dictionary)
        formatted_dict = apply_formatters_to_dict(
            TYPED_TRANSACTION_FORMATTERS,
            dictionary
        )
        return cls(formatted_dict)

    @classmethod
    def from_bytes(cls, encoded_transaction: HexBytes
        ) -> 'AccessListTransaction':
        if encoded_transaction[0] != cls.transaction_type:
            raise ValueError(f"Invalid transaction type {encoded_transaction[0]}")
        
        rlp_data = encoded_transaction[1:]
        decoded = rlp.decode(rlp_data, cls._signed_transaction_serializer)
        transaction_dict = transaction_rlp_to_rpc_structure(decoded)
        return cls.from_dict(transaction_dict)

    def as_dict(self) -> Dict[str, Any]:
        return dissoc(self._dict, 'type')

    def hash(self) -> bytes:
        unsigned_parts = [
            self._dict['chainId'],
            self._dict['nonce'],
            self._dict['gasPrice'],
            self._dict['gas'],
            self._dict['to'],
            self._dict['value'],
            self._dict['data'],
            self._dict['accessList'],
        ]
        encoded = rlp.encode(unsigned_parts, self._unsigned_transaction_serializer)
        prefix = bytes([self.transaction_type])
        return keccak(prefix + encoded)

    def payload(self) -> bytes:
        signed_parts = [
            self._dict['chainId'],
            self._dict['nonce'],
            self._dict['gasPrice'],
            self._dict['gas'],
            self._dict['to'],
            self._dict['value'],
            self._dict['data'],
            self._dict['accessList'],
            self._dict['v'],
            self._dict['r'],
            self._dict['s'],
        ]
        encoded = rlp.encode(signed_parts, self._signed_transaction_serializer)
        prefix = bytes([self.transaction_type])
        return prefix + encoded

    def vrs(self) -> Tuple[int, int, int]:
        return (self._dict['v'], self._dict['r'], self._dict['s'])
