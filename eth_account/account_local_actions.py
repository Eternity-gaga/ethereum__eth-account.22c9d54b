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
    def unsafe_sign_hash(
        self,
        message_hash: Union[HexStr, bytes, int],
        private_key: PrivateKeyType,
    ) -> SignedMessage:
        pass

    @combomethod
    @abstractmethod
    def sign_message(self, signable_message: SignableMessage, private_key:
        PrivateKeyType) ->SignedMessage:
        """Sign a message using a private key.
    
        Args:
            signable_message: The message to be signed
            private_key: The private key to sign with
        
        Returns:
            A SignedMessage object containing:
            - messageHash: The hash of the original message
            - r: The r component of the signature
            - s: The s component of the signature
            - v: The recovery id
            - signature: The full signature
            - message: The original message
        """
        message_hash = signable_message.message_hash
        signature = private_key.sign_msg_hash(message_hash)
    
        return SignedMessage(
            messageHash=message_hash,
            r=signature.r,
            s=signature.s,
            v=signature.v,
            signature=signature.to_bytes(),
            message=signable_message
        )

    @combomethod
    @abstractmethod
    def sign_transaction(
        self,
        transaction_dict: TransactionDictType,
        private_key: PrivateKeyType,
        blobs: Optional[Blobs] = None,
    ) -> SignedTransaction:
        pass

    @combomethod
    @abstractmethod
    def sign_typed_data(self, private_key: PrivateKeyType, domain_data:
        Optional[Dict[str, Any]]=None, message_types: Optional[Dict[str, Any]]=
        None, message_data: Optional[Dict[str, Any]]=None, full_message:
        Optional[Dict[str, Any]]=None) ->SignedMessage:
        """Sign EIP-712 typed structured data.
    
        Args:
            private_key: The private key to sign with
            domain_data: The EIP-712 domain data
            message_types: The type definitions for the message
            message_data: The message data to be signed
            full_message: Pre-constructed message containing all components
        
        Returns:
            SignedMessage: The signed message object
        """
        from eth_account.messages import encode_typed_data
        from eth_account import Account
    
        if full_message is None:
            if None in (domain_data, message_types, message_data):
                raise ValueError("If full_message is not provided, domain_data, "
                               "message_types and message_data must be provided")
            full_message = {
                'types': message_types,
                'domain': domain_data,
                'message': message_data,
                'primaryType': 'Message'  # Default primary type
            }
    
        signable_message = encode_typed_data(full_message)
        return Account.sign_message(signable_message, private_key)
