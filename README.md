# CertGraph

## A tool to crawl the graph of certificate Alternate Names

CertGraph crawls SSL certificates creating a directed graph where each domain is a node and the certificate alternative names for that domain's certificate are the edges to other domain nodes. New domains are printed as they are found. In Detailed mode upon completion the Graph's adjacency list is printed.

Crawling defaults to collecting certificate by connecting over TCP, however there are multiple drivers that can search [Certificate Transparency](https://www.certificate-transparency.org/) logs.

This tool was designed to be used for host name enumeration via SSL certificates, but it can also show you a "chain" of trust between domains and the certificates that re-used between them.

[Blog post with more information](https://lanrat.com/certgraph/)

## Usage

```console
Usage of ./certgraph: [OPTION]... HOST...
        https://github.com/lanrat/certgraph
OPTIONS:
  -apex
     for every domain found, add the apex domain of the domain's parent
  -cdn
     include certificates from CDNs
  -censys-appid string
     censys API AppID (or set $CENSYS_API_ID)
  -censys-secret string
     censys API Secret (or set $CENSYS_API_SECRET)
  -ct-expired
     include expired certificates in certificate transparency search
  -ct-subdomains
     include sub-domains in certificate transparency search
  -ctlogs-key string
     ctlogs.dev API key (or set $CTLOGS_API_KEY)
  -ctlogs-timeout uint
     seconds allowed for each domain's ctlogs.dev searches and certificate lookups (default 120)
  -depth uint
     maximum BFS depth to go (default 5)
  -details
     print details about the domains crawled
  -dns
     check for DNS records to determine if domain is registered
  -driver string
     driver(s) to use [crtsh, smtp, censys, ctlogs, http] (default "http")
  -json
     print the graph as json, can be used for graph in web UI
  -parallel uint
     number of certificates to retrieve in parallel (default 10)
  -regex string
     regex domains must match to be part of the graph
  -sanscap int
     maximum number of uniq apex domains in certificate to include, 0 has no limit (default 80)
  -save string
     save certs to folder in PEM format
  -serve string
     address:port to serve html UI on
  -timeout uint
     tcp timeout in seconds (default 10)
  -updatepsl
     Update the default Public Suffix List
  -verbose
     verbose logging
  -version
     print version and exit
```

## Drivers

CertGraph has multiple options for querying SSL certificates. The driver is responsible for retrieving the certificates for a given domain. Currently there are the following drivers:

* **http** this is the default driver which works by connecting to the hosts over HTTPS and retrieving the certificates from the SSL connection

* **smtp** like the *http* driver, but connects over port 25 and issues the *starttls* command to retrieve the certificates from the SSL connection

* **censys** this driver searches Certificate Transparency logs via [censys.io](https://search.censys.io/certificates). No packets are sent to any of the domains when using this driver. Requires Censys API keys

* **crtsh** this driver searches Certificate Transparency logs via [crt.sh](https://crt.sh/). No packets are sent to any of the domains when using this driver

* **ctlogs** this driver searches Certificate Transparency logs via the [ctlogs.dev](https://ctlogs.dev/) API. No packets are sent to any of the domains when using this driver. It works without an API key within a small daily allowance; a key from [ctlogs.dev](https://account.ctlogs.dev/) raises the limits. Each new certificate found costs one API request, and a warning is printed when requests are rate limited, after which ctlogs.dev queries are skipped until the limit resets. Without a Pro plan, `-ct-expired` only finds certificates that expired in the last 90 days

Multiple drivers can be combined, e.g. `-driver crtsh,ctlogs`. If one driver fails for a domain the results of the others are still used.

### API keys

Drivers that need credentials read them from environment variables, which is preferred over flags, as flags are visible in the process list and shell history. Secret values are never printed, and are redacted from the command recorded in `-json` output.

| Driver | Environment variables | Flags |
| --- | --- | --- |
| censys | `CENSYS_API_ID`, `CENSYS_API_SECRET` | `-censys-appid`, `-censys-secret` |
| ctlogs | `CTLOGS_API_KEY` (optional) | `-ctlogs-key` |

```console
export CTLOGS_API_KEY=...
certgraph -driver ctlogs -ct-subdomains example.com
```

## Example

```console
$ ./certgraph -details eff.org
eff.org 0       Good    42E3E4605D8BB4608EB64936E2176A98B97EBF2E0F8F93A64A6640713C7D4325
maps.eff.org    1       Good    42E3E4605D8BB4608EB64936E2176A98B97EBF2E0F8F93A64A6640713C7D4325
https-everywhere-atlas.eff.org  1       Good    42E3E4605D8BB4608EB64936E2176A98B97EBF2E0F8F93A64A6640713C7D4325
httpse-atlas.eff.org    1       Good    42E3E4605D8BB4608EB64936E2176A98B97EBF2E0F8F93A64A6640713C7D4325
atlas.eff.org   1       Good    42E3E4605D8BB4608EB64936E2176A98B97EBF2E0F8F93A64A6640713C7D4325
kittens.eff.org 1       Good    42E3E4605D8BB4608EB64936E2176A98B97EBF2E0F8F93A64A6640713C7D4325
```

The above output represents the adjacency list for the graph for the root domain `eff.org`. The adjacency list is in the form:
`Node    Depth    Status    Cert-Fingerprint`

## [Releases](https://github.com/lanrat/certgraph/releases)

Pre-compiled releases are automatically built and uploaded to the [releases GitHub page](https://github.com/lanrat/certgraph/releases) using GitHub Actions. Releases are available for multiple platforms including Linux, macOS, and Windows.

## CI/CD

This project uses GitHub Actions for continuous integration and deployment:

* **Tests and Linting**: Automatically runs tests and linting on every push and pull request
* **Docker Images**: Automatically builds and pushes Docker images to GitHub Container Registry on version tags
* **Releases**: Automatically creates releases with pre-compiled binaries for multiple platforms using GoReleaser

### Docker

CertGraph is available as Docker image on the GitHub Container Registry

**GitHub Container Registry:**

```console
docker run --rm -it ghcr.io/lanrat/certgraph example.com
```

**Example output:**

```console
example.com
www.example.net
www.example.org
www.example.com
example.org
example.net
example.edu
www.example.edu
```

### Linux Distributions

* [BlackArch](https://blackarch.org)
* [Kali Linux](https://www.kali.org/)

## Compiling

To compile certgraph you must have a working Go 1.23 or newer compiler on your system.
To compile for the running system compilation is as easy as running make

```console
certgraph$ make
go build -o certgraph certgraph.go
```

Alternatively you can use `go install` to install with this one-liner:

```console
go install github.com/lanrat/certgraph@latest
```

### Development

For development, you can build and test the project using the provided Makefile:

```console
# Build the binary
make

# Run tests
make test

# Run linting
make lint

# Build Docker image locally
make docker
```

## [Web UI](https://lanrat.github.io/certgraph/)

A web UI is provided in the docs folder and is accessible at the github pages url [https://lanrat.github.io/certgraph/](https://lanrat.github.io/certgraph/), or can be run from the embedded web server by calling `certgraph --serve 127.0.0.1:8080`.

The web UI takes the output provided with the `-json` flag.
The JSON graph can be sent to the web interface as an uploaded file, remote URL, or as the query string using the data variable.

### [Example 1: eff.org](https://lanrat.github.io/certgraph/?data=https://gist.githubusercontent.com/lanrat/8187d01793bf3e578d76495182654206/raw/c49741b5206d81935febdf563452cc4346381e52/eff.json)

[![eff.org graph](https://cloud.githubusercontent.com/assets/164192/20861413/6ba0fcca-b944-11e6-857f-ddd613130ea3.png)](https://lanrat.github.io/certgraph/?data=https://gist.githubusercontent.com/lanrat/8187d01793bf3e578d76495182654206/raw/c49741b5206d81935febdf563452cc4346381e52/eff.json)

### [Example 2: google.com](https://lanrat.github.io/certgraph/?data=https://gist.githubusercontent.com/lanrat/1ab1e78aaf5798049650d8d8ad7b58a1/raw/426d3a2498626014cb5ba2856ad0899787e4103f/google.json)

[![google.com graph](https://cloud.githubusercontent.com/assets/164192/19752837/16cb8302-9bb5-11e6-810d-ea34594a63ef.png)](https://lanrat.github.io/certgraph/?data=https://gist.githubusercontent.com/lanrat/1ab1e78aaf5798049650d8d8ad7b58a1/raw/426d3a2498626014cb5ba2856ad0899787e4103f/google.json)

### [Example 3: whitehouse.gov](https://lanrat.github.io/certgraph/?data=https://gist.githubusercontent.com/lanrat/96c47dfee0faaaad633cc830b7e3b997/raw/3c79fed837cb3202e220de21d2a8eb128f4bbd9f/whitehouse.json)

[![whitehouse.gov graph](https://cloud.githubusercontent.com/assets/164192/20861407/4775ff26-b944-11e6-888c-4d93e3333494.png)](https://lanrat.github.io/certgraph/?data=https://gist.githubusercontent.com/lanrat/96c47dfee0faaaad633cc830b7e3b997/raw/3c79fed837cb3202e220de21d2a8eb128f4bbd9f/whitehouse.json)

## BygoneSSL detection

### Self Detection

CertGraph can be used to detect [BygoneSSL](https://insecure.design) DoS with the following options. CT-DRIVER can be any Certificate Transparency capable driver.
Provide all known input domains you own. If any domains you do not own are printed, then you are vulnerable.

```console
certgraph -depth 1 -driver CT-DRIVER -ct-subdomains -cdn -apex [DOMAIN]...
```

### Bug Bounty

If you want to find a vulnerable site that has a bug bounty, certgraph can be used with the following options and any driver. But you will have better luck with a non Certificate Transparency driver to ensure that the certificates in question are actually in use

```console
certgraph -cdn -dns -apex [DOMAIN]...
```

And domains that print `* Missing DNS for` have vulnerable certificates that should be rotated.
