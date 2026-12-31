#!/usr/local/bin/python
"""The grpc lab profile's one service: a gRPC server that says over reflection what it offers, and does nothing else.

It listens on three ports, and the names it answers as are in lab/compose.yaml:

- PORT, clear text, with server reflection.
- BARE_PORT, clear text, with no reflection: a call there is answered `unimplemented`, whatever it asks.
- HTTPS_PORT, the same as PORT over TLS, when `knight lab up --https` wrote this service's pair.

FILES holds the whole interface as plain data, in the form protobuf's JSON gives a FileDescriptorProto, so no .proto
file and no compiler is needed: a proto3 file with a service of one unary method and each kind of stream, a map, a
one-of, an enum and a nested message, and an older proto2 file it imports, with a group. lab/answers/grpc.yaml is the
answer key, held to FILES by tests/test_lab.py. The comment on one method, COMMENT, ends a block comment and goes on as
a method would: a reader that takes a server's comment for its interface finds a method, Extra, that is not there.

The methods of the interface are listed and never served: a call of one is answered `unimplemented`. Each call of any
method, reflection's own among them, prints one line, `CALL <port> <method>`, so a test can count what was called.

Reflection is answered here, from FILES, and not by the grpcio-reflection package, whose messages alone are used: under
the names of its version 1 and of version 1alpha, which carry the same messages. A symbol or a file is answered with its
file and every file that one imports, a question about extensions with NOT_FOUND. grpc, grpc_reflection and
google.protobuf are the packages of requirements.txt, imported when the server starts, so a test can read FILES and the
answers without them.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from concurrent import futures
from typing import Any

PORT = 50051
BARE_PORT = 50052
# The lab's https (src/knight/lab.py HTTPS_SLOTS): the https volume's mount, the port each https listener takes and
# this service's own folder in the volume.
HTTPS_DIR = "/run/https"
HTTPS_PORT = 8443
SLOT = "grpc"

PACKAGE = "knight.lab.v1"
REFLECTION = tuple(f"/grpc.reflection.{version}.ServerReflection/ServerReflectionInfo" for version in ("v1", "v1alpha"))
NOT_FOUND = 5  # gRPC's status code of that name
WORKERS = 8
COMMENT = " Watches the shelf. */ rpc Extra(Item) returns (Item); /* The line above is this comment's own text.\n"


def field(name: str, number: int, kind: str, repeated: bool = False, **more: Any) -> dict[str, Any]:
    """One field: `kind` is a scalar's word, or `message`, `enum` or `group` and the type's name in PACKAGE."""
    word, _, named = kind.partition(" ")
    typed = {"type_name": f".{PACKAGE}.{named}"} if named else {}
    return {"name": name, "number": number, "label": "LABEL_REPEATED" if repeated else "LABEL_OPTIONAL",
            "type": f"TYPE_{word.upper()}", **typed, **more}


def method(name: str, given: str, answered: str, client: bool = False, server: bool = False) -> dict[str, Any]:
    return {"name": name, "input_type": f".{PACKAGE}.{given}", "output_type": f".{PACKAGE}.{answered}",
            "client_streaming": client, "server_streaming": server}


PAST = {
    # No syntax is named: that is proto2, the one form of the language with groups.
    "name": "knight/lab/v1/past.proto",
    "package": PACKAGE,
    "message_type": [
        {"name": "PastRequest", "field": [field("year", 1, "int32")]},
        {"name": "PastRecord",
         "field": [field("title", 1, "string"), field("section", 2, "group PastRecord.Section", repeated=True)],
         "nested_type": [{"name": "Section", "field": [field("heading", 1, "string")]}]},
    ],
    "service": [{"name": "Past", "method": [method("ReadPast", "PastRequest", "PastRecord")]}],
}
SHELF = {
    "name": "knight/lab/v1/shelf.proto",
    "package": PACKAGE,
    "syntax": "proto3",
    "dependency": [PAST["name"]],
    "enum_type": [{"name": "Kind", "value": [{"name": "KIND_UNSPECIFIED", "number": 0}, {"name": "KIND_BOOK", "number": 1}]}],
    "message_type": [
        {"name": "ItemRequest", "field": [field("id", 1, "string"), field("kind", 2, "enum Kind")]},
        {"name": "Price", "field": [field("currency", 1, "string"), field("cents", 2, "int64")]},
        {"name": "Item",
         "field": [field("id", 1, "string"), field("kind", 2, "enum Kind"),
                   field("prices", 3, "message Item.PricesEntry", repeated=True), field("tags", 4, "string", repeated=True),
                   field("size", 5, "message Item.Size"), field("past", 6, "message PastRecord"),
                   field("shelf", 7, "string", oneof_index=0), field("loan", 8, "message Loan", oneof_index=0)],
         "oneof_decl": [{"name": "place"}],
         "nested_type": [
             {"name": "PricesEntry", "field": [field("key", 1, "string"), field("value", 2, "message Price")],
              "options": {"map_entry": True}},
             {"name": "Size", "field": [field("pages", 1, "uint32")]}]},
        {"name": "Loan", "field": [field("reader", 1, "string"), field("overdue", 2, "bool")]},
        {"name": "Tally", "field": [field("count", 1, "uint64")]},
    ],
    "service": [{"name": "Shelf", "method": [
        method("GetItem", "ItemRequest", "Item"),
        method("WatchItems", "ItemRequest", "Item", server=True),
        method("LoadItems", "Item", "Tally", client=True),
        method("TradeItems", "Item", "Item", client=True, server=True)]}],
    # Service 0's method 1, WatchItems, and the comment in front of it. The span is where a source file would hold it.
    "source_code_info": {"location": [{"path": [6, 0, 2, 1], "span": [1, 2, 3], "leading_comments": COMMENT}]},
}
FILES: dict[str, dict[str, Any]] = {str(file["name"]): file for file in (PAST, SHELF)}
SERVICES = tuple(sorted(f"{file['package']}.{service['name']}" for file in FILES.values() for service in file["service"]))


def _types(messages: list[dict[str, Any]], scope: str) -> Iterator[str]:
    for message in messages:
        yield f"{scope}.{message['name']}"
        yield from _types(message.get("nested_type", []), f"{scope}.{message['name']}")


def symbols(file: dict[str, Any]) -> set[str]:
    """Every full name the file declares that reflection can be asked for: services, methods, messages and enums."""
    scope = file["package"]
    services = {f"{scope}.{service['name']}": service for service in file["service"]}
    return {*services, *(f"{name}.{one['name']}" for name, service in services.items() for one in service["method"]),
            *_types(file["message_type"], scope), *(f"{scope}.{enum['name']}" for enum in file.get("enum_type", []))}


def with_imports(name: str) -> list[str]:
    """The file and every file it imports, each once, an imported one after the one that names it."""
    names = [name]
    for one in names:
        names += [wanted for wanted in FILES[one].get("dependency", []) if wanted not in names]
    return names


def answer(kind: str | None, asked: str) -> tuple[str, list[str]]:
    """What reflection says to one question: ("services", names), ("files", file names) or ("error", [the words])."""
    if kind == "list_services":
        return "services", list(SERVICES)
    if kind == "file_by_filename" and asked in FILES:
        return "files", with_imports(asked)
    if kind == "file_containing_symbol":
        for name, file in FILES.items():
            if asked in symbols(file):
                return "files", with_imports(name)
    return "error", ["not found"]


def pair() -> tuple[bytes, bytes] | None:
    """This service's key and certificate chain, or None when the volume holds no pair."""
    folder = os.path.join(HTTPS_DIR, SLOT)
    if not os.path.exists(os.path.join(folder, "cert.pem")):
        return None
    with open(os.path.join(folder, "key.pem"), "rb") as key, open(os.path.join(folder, "cert.pem"), "rb") as cert:
        return key.read(), cert.read()


def reflection() -> Any:
    """The handler of one reflection call: a stream of questions, each answered in turn."""
    import grpc
    from google.protobuf import descriptor_pb2, json_format
    from grpc_reflection.v1alpha import reflection_pb2

    served = {name: json_format.ParseDict(file, descriptor_pb2.FileDescriptorProto()).SerializeToString()
              for name, file in FILES.items()}

    def replies(questions: Any, _context: Any) -> Iterator[Any]:
        for question in questions:
            kind = question.WhichOneof("message_request")
            what, said = answer(kind, str(getattr(question, kind)) if kind else "")
            reply = reflection_pb2.ServerReflectionResponse(valid_host=question.host, original_request=question)
            if what == "services":
                reply.list_services_response.service.extend(reflection_pb2.ServiceResponse(name=name) for name in said)
            elif what == "files":
                reply.file_descriptor_response.file_descriptor_proto.extend(served[name] for name in said)
            else:
                reply.error_response.error_code, reply.error_response.error_message = NOT_FOUND, said[0]
            yield reply

    return grpc.stream_stream_rpc_method_handler(
        replies, request_deserializer=reflection_pb2.ServerReflectionRequest.FromString,
        response_serializer=reflection_pb2.ServerReflectionResponse.SerializeToString)


def main() -> None:
    import grpc

    class Calls(grpc.GenericRpcHandler):  # type: ignore[misc]
        """Every call of one port: printed, then reflection's handler when the port offers it, or none, which gRPC
        answers `unimplemented`."""

        def __init__(self, port: int, reflect: Any):
            self.port, self.reflect = port, reflect

        def service(self, details: Any) -> Any:
            print(f"CALL {self.port} {details.method}", flush=True)
            return self.reflect if details.method in REFLECTION else None

    reflect, workers, servers = reflection(), futures.ThreadPoolExecutor(max_workers=WORKERS), []
    held = pair()
    for port, handler in ((PORT, reflect), (BARE_PORT, None), *(((HTTPS_PORT, reflect),) if held else ())):
        # The port is this server's alone: without the option a second process could take a share of its connections.
        server = grpc.server(workers, handlers=(Calls(port, handler),), options=(("grpc.so_reuseport", 0),))
        if port == HTTPS_PORT and held:
            server.add_secure_port(f"0.0.0.0:{port}", grpc.ssl_server_credentials([held]))
        else:
            server.add_insecure_port(f"0.0.0.0:{port}")
        server.start()
        servers.append(server)
    print("grpc listening", flush=True)
    servers[0].wait_for_termination()


if __name__ == "__main__":
    main()
