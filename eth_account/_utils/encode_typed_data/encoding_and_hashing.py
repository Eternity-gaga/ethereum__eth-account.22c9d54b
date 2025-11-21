from typing import (
    Any,
    Dict,
    List,
    Optional,
    Set,
    Tuple,
    Union,
)

from eth_abi import (
    encode,
)
from eth_utils import (
    keccak,
    to_bytes,
    to_int,
)

from eth_account._utils.encode_typed_data.helpers import (
    EIP712_SOLIDITY_TYPES,
    is_0x_prefixed_hexstr,
    is_array_type,
    parse_core_array_type,
    parse_parent_array_type,
)


def get_primary_type(types: Dict[str, List[Dict[str, str]]]) -> str:
    custom_types = set(types.keys())
    custom_types_that_are_deps = set()

    for type_ in custom_types:
        type_fields = types[type_]
        for field in type_fields:
            parsed_type = parse_core_array_type(field["type"])
            if parsed_type in custom_types and parsed_type != type_:
                custom_types_that_are_deps.add(parsed_type)

    primary_type = list(custom_types.difference(custom_types_that_are_deps))
    if len(primary_type) == 1:
        return primary_type[0]
    else:
        raise ValueError("Unable to determine primary type")


def encode_field(types: Dict[str, List[Dict[str, str]]], name: str, type_:
    str, value: Any) ->Tuple[str, Union[int, bytes]]:
    """TODO: Implement this function"""
    if is_array_type(type_):
        parent_type = parse_parent_array_type(type_)
        if not isinstance(value, list):
            raise ValueError(f"Expected array value for type {type_}")
        encoded_elements = []
        for element in value:
            _, encoded_element = encode_field(types, name, parent_type, element)
            encoded_elements.append(encoded_element)
        return (type_, bytes(keccak(b''.join(encoded_elements))))
    
    core_type = parse_core_array_type(type_)
    if core_type in EIP712_SOLIDITY_TYPES:
        if core_type == "string":
            if not isinstance(value, str):
                raise ValueError(f"Expected string value for type {type_}")
            return (type_, bytes(keccak(text=value)))
        elif core_type == "bytes":
            if not isinstance(value, (str, bytes)):
                raise ValueError(f"Expected bytes/hex string for type {type_}")
            if isinstance(value, str):
                if not is_0x_prefixed_hexstr(value):
                    raise ValueError(f"Expected hex string for type {type_}")
                value = to_bytes(hexstr=value)
            return (type_, bytes(keccak(value)))
        elif core_type == "bool":
            if not isinstance(value, bool):
                raise ValueError(f"Expected boolean value for type {type_}")
            return (type_, int(value))
        elif core_type.startswith(("uint", "int")):
            if not isinstance(value, (str, int)):
                raise ValueError(f"Expected integer value for type {type_}")
            if isinstance(value, str):
                if not value.isdigit():
                    raise ValueError(f"Expected numeric string for type {type_}")
                value = int(value)
            return (type_, value)
        elif core_type == "address":
            if not isinstance(value, str):
                raise ValueError(f"Expected address string for type {type_}")
            return (type_, to_int(hexstr=value))
        else:
            return (type_, value)
    elif core_type in types:
        if value is None:
            raise ValueError(f"Expected non-null value for type {type_}")
        return (type_, hash_struct(core_type, types, value))
    else:
        raise ValueError(f"Invalid type {type_}")


def find_type_dependencies(
    type_: str,
    types: Dict[str, List[Dict[str, str]]],
    results: Optional[Set[str]] = None,
) -> Set[str]:
    if results is None:
        results = set()

    # a type must be a string
    if not isinstance(type_, str):
        raise ValueError(
            "Invalid find_type_dependencies input: expected string, got "
            f"`{type_}` of type `{type(type_)}`"
        )
    # get core type if it's an array type
    type_ = parse_core_array_type(type_)

    if (
        # don't look for dependencies of solidity types
        type_ in EIP712_SOLIDITY_TYPES
        # found a type that's already been added
        or type_ in results
    ):
        return results

    # found a type that isn't defined
    elif type_ not in types:
        raise ValueError(f"No definition of type `{type_}`")

    results.add(type_)

    for field in types[type_]:
        find_type_dependencies(field["type"], types, results)
    return results


def encode_type(type_: str, types: Dict[str, List[Dict[str, str]]]) -> str:
    result = ""
    unsorted_deps = find_type_dependencies(type_, types)
    if type_ in unsorted_deps:
        unsorted_deps.remove(type_)

    deps = [type_] + sorted(list(unsorted_deps))
    for type_ in deps:
        children_list = []
        for child in types[type_]:
            child_type = child["type"]
            child_name = child["name"]
            children_list.append(f"{child_type} {child_name}")

        result += f"{type_}({','.join(children_list)})"

    return result


def hash_type(type_: str, types: Dict[str, List[Dict[str, str]]]) -> bytes:
    return bytes(keccak(text=encode_type(type_, types)))


def encode_data(
    type_: str,
    types: Dict[str, List[Dict[str, str]]],
    data: Dict[str, Any],
) -> bytes:
    encoded_types: List[str] = ["bytes32"]
    encoded_values: List[Union[bytes, int]] = [hash_type(type_, types)]

    for field in types[type_]:
        type, value = encode_field(
            types, field["name"], field["type"], data.get(field["name"])
        )
        encoded_types.append(type)
        encoded_values.append(value)

    return bytes(encode(encoded_types, encoded_values))


def hash_struct(
    type_: str,
    types: Dict[str, List[Dict[str, str]]],
    data: Dict[str, Any],
) -> bytes:
    encoded = encode_data(type_, types, data)
    return bytes(keccak(encoded))


def hash_eip712_message(
    # returns the same hash as `hash_struct`, but automatically determines primary type
    message_types: Dict[str, List[Dict[str, str]]],
    message_data: Dict[str, Any],
) -> bytes:
    primary_type = get_primary_type(message_types)
    return bytes(keccak(encode_data(primary_type, message_types, message_data)))


def hash_domain(domain_data: Dict[str, Any]) -> bytes:
    eip712_domain_map = {
        "name": {"name": "name", "type": "string"},
        "version": {"name": "version", "type": "string"},
        "chainId": {"name": "chainId", "type": "uint256"},
        "verifyingContract": {"name": "verifyingContract", "type": "address"},
        "salt": {"name": "salt", "type": "bytes32"},
    }

    for k in domain_data.keys():
        if k not in eip712_domain_map.keys():
            raise ValueError(f"Invalid domain key: `{k}`")

    domain_types = {
        "EIP712Domain": [
            eip712_domain_map[k] for k in eip712_domain_map.keys() if k in domain_data
        ]
    }

    return hash_struct("EIP712Domain", domain_types, domain_data)
