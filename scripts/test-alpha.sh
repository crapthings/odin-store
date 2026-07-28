#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
rdf_root=${ODIN_RDF_PATH:-"$root/../odin-rdf"}
sparql_root=${ODIN_SPARQL_PATH:-"$root/../odin-sparql"}

if [ ! -d "$rdf_root" ] || [ ! -d "$sparql_root" ]; then
  echo "odin-store: set ODIN_RDF_PATH and ODIN_SPARQL_PATH to checked-out dependencies" >&2
  exit 2
fi

cd "$root"
odin test format -vet -collection:odin-rdf="$rdf_root" -collection:odin-sparql="$sparql_root"
odin test reference -vet -collection:odin-rdf="$rdf_root" -collection:odin-sparql="$sparql_root"
odin test native -vet -collection:odin-rdf="$rdf_root" -collection:odin-sparql="$sparql_root"
odin test api-consumer -vet -collection:odin-rdf="$rdf_root" -collection:odin-sparql="$sparql_root"
