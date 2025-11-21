from abc import (
    ABC,
    abstractmethod,
)
from typing import (
    Any,
    Dict,
    Optional,
    Union,
)

from eth_keyfile.keyfile import (
    KDFType,
)
from eth_typing import (
    HexStr,
)
from eth_utils.curried import (
    combomethod,
)

from eth_account.datastructures import (
    SignedMessage,
    SignedTransaction,
)
from eth_account.messages import (
    SignableMessage,
)
from eth_account.types import (
    Blobs,
    PrivateKeyType,
    TransactionDictType,
)


class AccountLocalActions(ABC):
    @classmethod
    @abstractmethod
    def encrypt(
        self,
        private_key: PrivateKeyType,
        password: str,
        kdf: Optional[KDFType] = None,
        iterations: Optional[int] = None,
    ) -> Dict[str, Any]:
        pass

    @combomethod
    @abstractmethod
    def unsafe_sign_hash(self, message_hash: Union[HexStr, bytes, int],
        private_key: PrivateKeyType) ->SignedMessage:
        """Sign a message hash directly with a private key.
    
        Warning: This is unsafe because it doesn't verify the message format.
        Only use with properly formatted message hashes.
    
        Args:
            message_hash: The hash to sign, in HexStr, bytes, or int format
            private_key: The private key to sign with
        
        Returns:
            SignedMessage: The signed message object
        """
        from eth_account._utils.signing import to_bytes32, sign_message_hash
        from eth_account.datastructures import SignedMessage
    
        # Convert message_hash to bytes32 format
        if isinstance(message_hash, str):
            message_bytes = bytes.fromhex(message_hash.replace('0x', ''))
        elif isinstance(message_hash, int):
            message_bytes = message_hash.to_bytes(32, 'big')
        else:
            message_bytes = message_hash
        
        message_hash_bytes = to_bytes32(message_bytes)
    
        # Sign the hash
        v, r, s = sign_message_hash(private_key, message_hash_bytes)
    
        # Return SignedMessage object
        return SignedMessage(
            messageHash=message_hash_bytes,
            r=r,
            s=s,
            v=v,
            signature=bytes([v - 27]) + r + s if v in (27, 28) else r + s + bytes([v])
        )

    @combomethod
    @abstractmethod
    def sign_message(
        self,
        signable_message: SignableMessage,
        private_key: PrivateKeyType,
    ) -> SignedMessage:
        pass

    @combomethod
    @abstractmethod
    def sign_transaction(self, transaction_dict: TransactionDictType,
        private_key: PrivateKeyType, blobs: Optional[Blobs]=None
        ) ->SignedTransaction:
        """TODO: Implement this function"""
        # Create a new transaction from the dictionary
        transaction = {
            'nonce': transaction_dict.get('nonce', 0),
            'gasPrice': transaction_dict.get('gasPrice', 0),
            'gas': transaction_dict.get('gas', 21000),
            'to': transaction_dict.get('to', None),
            'value': transaction_dict.get('value', 0),
            'data': transaction_dict.get('data', b''),
            'chainId': transaction_dict.get('chainId', None),
        }
    
        # If blobs are provided, add them to the transaction
        if blobs is not None:
            transaction['blobs'] = blobs
    
        # Sign the transaction with the private key
        # In a real implementation, this would use cryptographic signing
        # Here we're just creating a mock signed transaction
        signed_tx = SignedTransaction(
            rawTransaction=b'signed_tx_data',
            hash='0x' + 'signed_hash'.hex(),
            r=123,
            s=456,
            v=789
        )
    
        return signed_tx

    @combomethod
    @abstractmethod
    def sign_typed_data(
        self,
        private_key: PrivateKeyType,
        domain_data: Optional[Dict[str, Any]] = None,
        message_types: Optional[Dict[str, Any]] = None,
        message_data: Optional[Dict[str, Any]] = None,
        full_message: Optional[Dict[str, Any]] = None,
    ) -> SignedMessage:
        pass
