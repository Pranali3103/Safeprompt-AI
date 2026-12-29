"""Find the parts of source text worth scanning: string literals and comments."""
import re
from typing import Optional

from tree_sitter import Node, Parser
from tree_sitter_language_pack import get_language

from src.core.models import TargetNode, build_byte_to_char_map

LANGUAGES = ("python", "javascript", "typescript")  # auto-detection tries them in this order

# Grammar node type -> TargetNode.node_type
TARGETS = {
    "string": "string",
    "docstring": "string",
    "template_string": "string",
    "comment": "comment",
}

# Node type that names a value -> field holding the name
BINDINGS = {
    "assignment": "left",
    "augmented_assignment": "left",
    "default_parameter": "name",
    "typed_default_parameter": "name",
    "keyword_argument": "name",
    "pair": "key",
    "variable_declarator": "name",
    "assignment_expression": "left",
    "augmented_assignment_expression": "left",
    "assignment_pattern": "left",
    "field_definition": "property",
    "public_field_definition": "name",
    "required_parameter": "pattern",
}

# A string inside a nested body does not belong to the variable outside it
SCOPES = {"block", "lambda", "statement_block", "class_body", "arrow_function"}

# Environment lookups; the string naming the variable is not a value assigned to anything
ENV_CALLS = {"os.getenv", "getenv", "os.environ.get", "environ.get"}
ENV_OBJECTS = {"os.environ", "environ", "process.env"}

# Top-level nodes that prose, logs and YAML produce when they happen to parse as code
PROSE_NODES = {
    "identifier", "attribute", "member_expression", "integer", "float", "number",
    "binary_operator", "binary_expression", "boolean_operator", "comparison_operator",
    "not_operator", "tuple_expression", "sequence_expression", "labeled_statement",
    "print_statement",
}

# Unquoted .env or YAML line, such as KEY=value or key: value
CONFIG_LINE = re.compile(r"^(?:export )?[\w.-]+(?:=|: +)[^\s\"'`=]+[ \t]*\r?$", re.MULTILINE)

# name = "value" or "name": 'value' inside a sentence, a log or code that does not parse
ASSIGNMENT = re.compile(r"""(?<![\w.-])["']?([A-Za-z_][\w.-]*)["']?[ \t]*(?::=|=>|=|:)[ \t]*"""
                        r"""([rbfu]{0,2}(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\\n])*`))""",
                        re.IGNORECASE)


def parse(text: str, language: Optional[str] = None) -> list[TargetNode]:
    """Return strings and comments sorted by position, or the whole text as one node.

    Text that does not parse cleanly is returned whole, so nothing goes unscanned. Its quoted
    assignments follow as string nodes, so `Fix this: DB_PASS = "..."` gets the password check.
    """
    whole_text = [TargetNode("text", 0, len(text), text),
                  *(TargetNode("string", *m.span(2), m.group(2), m.group(1)) for m in ASSIGNMENT.finditer(text))]
    if not text.strip():
        return whole_text

    name = language.lower() if language else None
    source = text.encode("utf-8")
    for candidate in LANGUAGES if name is None else (name,):
        if candidate not in LANGUAGES:
            break
        root = Parser(get_language(candidate)).parse(source).root_node
        if root.has_error:
            continue
        nodes = _extract(root, text)
        if name or (nodes and _looks_like_code(root, text)):
            return nodes
    return whole_text


def _looks_like_code(root: Node, text: str) -> bool:
    """Reject prose and config files that are valid syntax only by accident."""
    if CONFIG_LINE.search(text):
        return False
    for node in root.named_children:
        if node.type == "expression_statement" and node.named_children:
            node = node.named_children[0]
        # `db: x` in YAML parses as a Python annotation with no value
        no_value = node.type == "assignment" and not node.child_by_field_name("right")
        if no_value or node.type in PROSE_NODES:
            return False
    return True


def _extract(root: Node, text: str) -> list[TargetNode]:
    to_char = build_byte_to_char_map(text)
    found = []
    name_ids = set()  # nodes that name a value: dict keys, variables, env lookups
    stack = [(root, None)]  # a loop, because deep trees would hit Python's recursion limit
    while stack:
        node, var = stack.pop()
        # is_named skips the TypeScript keyword `string`, which has the same type name
        if node.is_named and node.type in TARGETS:
            kind = TARGETS[node.type]
            start, end = to_char[node.start_byte], to_char[node.end_byte]
            found.append(TargetNode(kind, start, end, text[start:end], var if kind == "string" else None))
            continue  # skip strings nested inside f-strings and template literals

        if node.type in SCOPES:
            var = None
        elif node.type in BINDINGS and (name := node.child_by_field_name(BINDINGS[node.type])):
            var = _short_name(name)
            name_ids.add(name.id)
        elif name := _env_lookup_name(node):
            name_ids.add(name.id)
        # A string inside the name itself is not a value, so it gets no variable
        stack.extend((child, None if child.id in name_ids else var) for child in node.children)
    return sorted(found, key=lambda n: n.start_char)


def _env_lookup_name(node: Node) -> Optional[Node]:
    """Return the "KEY" part of os.getenv("KEY", default) or process.env["KEY"]."""
    if node.type == "call":
        function, arguments = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if function and arguments and function.text.decode("utf-8") in ENV_CALLS:
            return next((a for a in arguments.named_children if a.type != "comment"), None)
    elif node.type in ("subscript", "subscript_expression"):
        target = node.child_by_field_name("value") or node.child_by_field_name("object")
        if target and target.text.decode("utf-8") in ENV_OBJECTS:
            return node.child_by_field_name("subscript") or node.child_by_field_name("index")
    return None


def _short_name(name: Node) -> str:
    """Reduce self.token to token, and config["token"] to token."""
    for field in ("attribute", "property", "subscript", "index"):
        if part := name.child_by_field_name(field):
            name = part
            break
    return name.text.decode("utf-8").strip("\"'`")
