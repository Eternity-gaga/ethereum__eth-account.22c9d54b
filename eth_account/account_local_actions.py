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
    def encrypt(self, private_key: PrivateKeyType, password: str, kdf: Optional
        [KDFType]=None, iterations: Optional[int]=None) ->Dict[str, Any]:
        """TODO: Implement this function"""
        import uuid
        from eth_keys import keys
        from eth_utils import (
            keccak,
            to_bytes,
            to_hex,
        )
        from Crypto.Cipher import AES
        import os
        import scrypt
        import hashlib
    
        # Generate a random salt
        salt = os.urandom(32)
    
        # Default to scrypt if no KDF specified
        if kdf is None:
            kdf = 'scrypt'
    
        # Derive key from password using specified KDF
        if kdf == 'scrypt':
            # Default parameters for scrypt
            N = 1 << 18 if iterations is None else iterations
            r = 8
            p = 1
            derived_key = scrypt.hash(password, salt, N, r, p, 32)
        elif kdf == 'pbkdf2':
            # Default iterations for pbkdf2
            c = 262144 if iterations is None else iterations
            derived_key = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, c, 32)
        else:
            raise ValueError("Unsupported KDF: {}".format(kdf))
    
        # Generate random IV
        iv = os.urandom(16)
    
        # Create cipher
        cipher = AES.new(derived_key[:16], AES.MODE_CTR, nonce=iv)
    
        # Ensure private key is bytes
        if isinstance(private_key, str):
            private_key = to_bytes(hexstr=private_key)
        elif isinstance(private_key, int):
            private_key = to_bytes(private_key)
    
        # Encrypt private key
        ciphertext = cipher.encrypt(private_key)
    
        # Generate MAC
        mac = keccak(derived_key[16:32] + ciphertext)
    
        # Generate address from private key
        private_key_obj = keys.PrivateKey(private_key)
        address = private_key_obj.public_key.to_checksum_address()
    
        # Build the result dictionary
        result = {
            'version': 3,
            'id': str(uuid.uuid4()),
            'address': address,
            'crypto': {
                'ciphertext': to_hex(ciphertext),
                'cipherparams': {
                    'iv': to_hex(iv),
                },
                'cipher': 'aes-128-ctr',
                'kdf': kdf,
                'kdfparams': {
                    'dklen': 32,
                    'salt': to_hex(salt),
                },
                'mac': to_hex(mac),
            },
        }
    
        # Add KDF-specific parameters
        if kdf == 'scrypt':
            result['crypto']['kdfparams'].update({
                'n': N,
                'r': r,
                'p': p,
            })
        elif kdf == 'pbkdf2':
            result['crypto']['kdfparams'].update({
                'c': c,
                'prf': 'hmac-sha256',
            })
    
        return result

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
    def sign_transaction(
        self,
        transaction_dict: TransactionDictType,
        private_key: PrivateKeyType,
        blobs: Optional[Blobs] = None,
    ) -> SignedTransaction:
        pass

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
