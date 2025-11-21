from typing import (
    Any,
    List,
)

from eth_utils import (
    is_hexstr,
)


def _get_eip712_solidity_types() ->List[str]:
    """Returns a list of all basic Solidity types supported in EIP-712"""
    elementary_types = ["address", "bool"]
    fixed_bytes = [f"bytes{i}" for i in range(1, 33)]
    int_types = [f"int{i}" for i in range(8, 257, 8)]
    uint_types = [f"uint{i}" for i in range(8, 257, 8)]
    dynamic_types = ["string", "bytes"]
    
    return elementary_types + fixed_bytes + int_types + uint_types + dynamic_types


EIP712_SOLIDITY_TYPES = _get_eip712_solidity_types()


def is_array_type(type_: str) ->bool:
    """TODO: Implement this function"""
    return "[" in type_ and "]" in type_ and type_.index("[") < type_.index("]")


def is_0x_prefixed_hexstr(value: Any) -> bool:
    return bool(is_hexstr(value) and value.startswith("0x"))


# strip all brackets: Person[][] -> Person
def parse_core_array_type(type_: str) -> str:
    if is_array_type(type_):
        type_ = type_[: type_.index("[")]
    return type_


# strip only last set of brackets: Person[3][1] -> Person[3]
def parse_parent_array_type(type_: str) -> str:
    if is_array_type(type_):
        type_ = type_[: type_.rindex("[")]
    return type_
