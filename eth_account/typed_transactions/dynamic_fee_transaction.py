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
    Binary,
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

from .access_list_transaction import (
    access_list_sede_type,
)
from .base import (
    TYPED_TRANSACTION_FORMATTERS,
    _TypedTransactionImplementation,
)


class DynamicFeeTransaction(_TypedTransactionImplementation):
    """
    Represents a dynamic fee transaction access per EIP-1559.
    """
    transaction_type = 2
    unsigned_transaction_fields = ('chainId', big_endian_int), ('nonce',
        big_endian_int), ('maxPriorityFeePerGas', big_endian_int), (
        'maxFeePerGas', big_endian_int), ('gas', big_endian_int), ('to',
        Binary.fixed_length(20, allow_empty=True)), ('value', big_endian_int
        ), ('data', binary), ('accessList', access_list_sede_type)
    signature_fields = ('v', big_endian_int), ('r', big_endian_int), ('s',
        big_endian_int)
    transaction_field_defaults = {'type': b'0x2', 'chainId': 0, 'to': b'',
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
        for key in dictionary:
            if key not in LEGACY_TRANSACTION_VALID_VALUES:
                if key == 'maxPriorityFeePerGas' or key == 'maxFeePerGas':
                    if not is_int_or_prefixed_hexstr(dictionary[key]):
                        raise ValueError(f"{key} must be an integer or hex string")
                elif key == 'accessList':
                    if not is_rpc_structured_access_list(dictionary[key]):
                        raise ValueError("accessList must be a list of access list entries")
                else:
                    raise ValueError(f"Invalid field {key} for DynamicFeeTransaction")

    @classmethod
    def from_dict(cls, dictionary: Dict[str, Any], blobs: Optional[Blobs]=None
        ) -> 'DynamicFeeTransaction':
        cls.assert_valid_fields(dictionary)
        formatted_dict = pipe(
            dictionary,
            dissoc('type'),
            partial(apply_formatters_to_dict, TYPED_TRANSACTION_FORMATTERS),
        )
        return cls(formatted_dict)

    @classmethod
    def from_bytes(cls, encoded_transaction: HexBytes
        ) -> 'DynamicFeeTransaction':
        if encoded_transaction[0] != cls.transaction_type:
            raise ValueError(f"Wrong transaction type {encoded_transaction[0]}")
        rlp_data = encoded_transaction[1:]
        decoded = rlp.decode(rlp_data, cls._signed_transaction_serializer)
        dictionary = transaction_rlp_to_rpc_structure(decoded)
        dictionary['type'] = cls.transaction_type
        return cls.from_dict(dictionary)

    def as_dict(self) -> Dict[str, Any]:
        dictionary = self._dict.copy()
        dictionary['type'] = self.transaction_type
        return dictionary

    def hash(self) -> bytes:
        unsigned_parts = [
            self._dict['chainId'],
            self._dict['nonce'],
            self._dict['maxPriorityFeePerGas'],
            self._dict['maxFeePerGas'],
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
            self._dict['maxPriorityFeePerGas'],
            self._dict['maxFeePerGas'],
            self._dict['gas'],
            self._dict['to'],
            self._dict['value'],
            self._dict['data'],
            self._dict['accessList'],
            self._dict.get('v', 0),
            self._dict.get('r', 0),
            self._dict.get('s', 0),
        ]
        return rlp.encode(signed_parts, self._signed_transaction_serializer)

    def vrs(self) -> Tuple[int, int, int]:
        return (
            self._dict.get('v', 0),
            self._dict.get('r', 0),
            self._dict.get('s', 0),
        )
