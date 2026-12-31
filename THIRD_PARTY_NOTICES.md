# Third-party notices

The `wideowl-gate` binary is licensed under the Apache License 2.0 (see `LICENSE`). It is built
with Go and statically links the third-party software listed below, which is used under the
licences reproduced or referenced here. Each entry names the module path and version, which the
release build checks against the modules recorded in the binary (`go version -m wideowl-gate`).

## Go standard library and runtime

- Component: Go standard library and runtime (the Go version is recorded in the binary)
- Licence: BSD-3-Clause
- Copyright 2009 The Go Authors.
- Licence text: see "BSD-3-Clause (The Go Authors)" below.

## golang.org/x/text v0.45.0

- Licence: BSD-3-Clause
- Copyright 2009 The Go Authors.
- Licence text: see "BSD-3-Clause (The Go Authors)" below.

## go.yaml.in/yaml/v4 v4.0.0

- Licence: Apache-2.0 and MIT
- Apache-2.0 licence text: identical to the `LICENSE` file distributed with `wideowl-gate`.
- MIT licence text: see "MIT (libyaml, Kirill Simonov)" below.
- NOTICE file of go.yaml.in/yaml/v4 v4.0.0, reproduced as distributed:

```text
The following files were ported to Go from C files of libyaml, and thus are
still covered by their original MIT license, with the additional copyright
starting in 2011 when the project was ported over:

- internal/libyaml/api.go
- internal/libyaml/emitter.go
- internal/libyaml/parser.go
- internal/libyaml/reader.go
- internal/libyaml/scanner.go
- internal/libyaml/writer.go
- internal/libyaml/yaml.go
- internal/libyaml/yamlprivate.go

Copyright 2006-2010 Kirill Simonov
https://opensource.org/license/mit

All the remaining project files are covered by the Apache license:

Copyright 2011-2019 Canonical Ltd
Copyright 2025 The go-yaml Project Contributors
http://www.apache.org/licenses/LICENSE-2.0
```

## github.com/santhosh-tekuri/jsonschema/v6 v6.0.3

- Licence: Apache-2.0
- Apache-2.0 licence text: identical to the `LICENSE` file distributed with `wideowl-gate`.
- Includes the JSON Schema meta-schemas (drafts 4, 6, 7, 2019-09 and 2020-12) published by
  json-schema.org.

## Licence texts

### BSD-3-Clause (The Go Authors)

Applies to the Go standard library and runtime and to golang.org/x/text v0.45.0.

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### MIT (libyaml, Kirill Simonov)

Applies to the files of go.yaml.in/yaml/v4 v4.0.0 listed in its NOTICE above.

```text
Copyright (c) 2006-2010 Kirill Simonov

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Apache License 2.0

Applies to go.yaml.in/yaml/v4 v4.0.0 (except the files listed in its NOTICE) and to
github.com/santhosh-tekuri/jsonschema/v6 v6.0.3. The full text is the `LICENSE` file
distributed with `wideowl-gate`.
