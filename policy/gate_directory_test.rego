package knight.gate_directory_test

# Knight's own reader of a collected Windows directory. It is analyze class, so it runs with no approval, in the identity
# lane alone, and where the catalog calls it proposed the gate refuses it.

import rego.v1

import data.knight.gate_test as g

read := object.union(g.recon, {"lane": "identity", "tool": "directory-paths"})

waiting := object.union(data.catalog.tools, {"directory-paths": object.union(data.catalog.tools["directory-paths"], {"status": "proposed"})})

test_the_directory_reader_is_refused_where_the_catalog_calls_it_proposed if {
	not g.allowed(read) with data.catalog.tools as waiting
	"tool \"directory-paths\" has status \"proposed\", which the gate refuses" in g.reasons(read) with data.catalog.tools as waiting
}

# Failed before the catalog called the reader current.
test_the_directory_reader_runs_in_the_identity_lane_alone_with_no_approval if {
	data.catalog.tools["directory-paths"].class == "analyze"
	g.allowed(read)
	not g.allowed(object.union(read, {"lane": "web"}))
}
