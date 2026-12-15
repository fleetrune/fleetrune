// A module of its own only so that the fixtures stay out of the archive Go
// makes for `go install github.com/fleetrune/fleetrune/cmd/...@version`: some
// have hostile file names that Go refuses. There is no Go code here.
module github.com/fleetrune/fleetrune/testdata

go 1.26.0
