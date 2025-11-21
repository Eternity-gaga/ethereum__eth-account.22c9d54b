from typing import (
    Any,
    Dict,
    Optional,
    Tuple,
    Union,
)

from eth_utils.curried import (
    hexstr_if_str,
    to_int,
)
from eth_utils.toolz import (
    pipe,
)
from hexbytes import (
    HexBytes,
)

from eth_account._utils.transaction_utils import (
    normalize_transaction_dict,
    set_transaction_type_if_needed,
)
from eth_account._utils.validation import (
    is_int_or_prefixed_hexstr,
)
from eth_account.types import (
    Blobs,
)

from .access_list_transaction import (
    AccessListTransaction,
)
from .base import (
    _TypedTransactionImplementation,
)
from .blob_transactions.blob_transaction import (
    BlobPooledTransactionData,
    BlobTransaction,
)
from .dynamic_fee_transaction import (
    DynamicFeeTransaction,
)


class TypedTransaction:
    """
    Represents a Typed Transaction as per EIP-2718.
    The currently supported Transaction Types are:

     * EIP-2930's AccessListTransaction
     * EIP-1559's DynamicFeeTransaction
     * EIP-4844's BlobTransaction

    """

    def __init__(self, transaction_type: int, transaction: _TypedTransactionImplementation):
        """Should not be called directly. Use instead the 'from_dict' method."""
        self.transaction_type = transaction_type
        self.transaction = transaction

    @property
    def blob_data(self) -> Optional[BlobPooledTransactionData]:
        """Returns the blobs associated with this transaction."""
        if hasattr(self.transaction, 'blob_data'):
            return self.transaction.blob_data
        return None

    @classmethod
    def from_dict(cls, dictionary: Dict[str, Any], blobs: Optional[Blobs] = None) -> 'TypedTransaction':
        """
        Builds a TypedTransaction from a dictionary.
        Verifies the dictionary is well formed.
        """
        normalized_dict = normalize_transaction_dict(dictionary)
        transaction_type = normalized_dict.get('type')
        
        if transaction_type is None:
            normalized_dict = set_transaction_type_if_needed(normalized_dict)
            transaction_type = normalized_dict.get('type', 0)
        
        transaction_type = pipe(transaction_type, hexstr_if_str(to_int))
        
        if transaction_type == 1:
            transaction = AccessListTransaction.from_dict(normalized_dict)
        elif transaction_type == 2:
            transaction = DynamicFeeTransaction.from_dict(normalized_dict)
        elif transaction_type == 3:
            if blobs is None:
                raise ValueError("BlobTransaction requires blobs")
            transaction = BlobTransaction.from_dict(normalized_dict, blobs)
        else:
            raise ValueError(f"Unknown transaction type: {transaction_type}")
            
        return cls(transaction_type, transaction)

    @classmethod
    def from_bytes(cls, encoded_transaction: HexBytes) -> 'TypedTransaction':
        """Builds a TypedTransaction from a signed encoded transaction."""
        if not encoded_transaction:
            raise ValueError("Empty transaction data")
            
        transaction_type = encoded_transaction[0]
        payload = encoded_transaction[1:]
        
        if transaction_type == 1:
            transaction = AccessListTransaction.decode(payload)
        elif transaction_type == 2:
            transaction = DynamicFeeTransaction.decode(payload)
        elif transaction_type == 3:
            transaction = BlobTransaction.decode(payload)
        else:
            raise ValueError(f"Unknown transaction type: {transaction_type}")
            
        return cls(transaction_type, transaction)

    def hash(self) -> bytes:
        """
        Hashes this TypedTransaction to prepare it for signing.

        As per the EIP-2718 specifications,
        the hashing format is dictated by the transaction type itself,
        and so we delegate the call.
        Note that the return type will be bytes.
        """
        return self.transaction.hash()

    def encode(self) -> bytes:
        """
        Encodes this TypedTransaction and returns it as bytes.

        The transaction format follows EIP-2718's typed transaction
        format (TransactionType || TransactionPayload).
        Note that we delegate to a transaction type's payload() method as
        the EIP-2718 does not prescribe a TransactionPayload format,
        leaving types free to implement their own encoding.
        """
        return bytes([self.transaction_type]) + self.transaction.encode()

    def as_dict(self) -> Dict[str, Any]:
        """Returns this transaction as a dictionary."""
        return self.transaction.as_dict()

    def vrs(self) -> Tuple[int, int, int]:
        """Returns (v, r, s) if they exist."""
        return self.transaction.vrs()
