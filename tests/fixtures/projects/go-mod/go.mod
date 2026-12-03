module example.com/scfx/app

go 1.21

toolchain go1.21.4

require (
	example.com/scfx/netlib v1.4.0
	example.com/scfx/old v0.1.0 // indirect
)

require example.com/scfx/single v2.0.0+incompatible

replace example.com/scfx/old => example.com/scfx/new v0.2.0

replace example.com/scfx/single => ../single
