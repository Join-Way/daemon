module github.com/join-way/daemon/agent

go 1.26

require github.com/join-way/daemon/protocol v0.0.0

// The protocol module lives in this repository (see go.work).
replace github.com/join-way/daemon/protocol => ../protocol
