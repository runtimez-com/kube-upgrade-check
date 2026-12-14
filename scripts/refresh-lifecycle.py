#!/usr/bin/env python3
"""Refresh catalog/lifecycle/*.json from the endoflife.date API.

The lifecycle catalog says when each release cycle of a runtime or data service (PostgreSQL 14,
Node.js 22, Redis 7.2) stops getting security fixes. The CLI ships it inside the binary and never
fetches anything at scan time; this script is the only thing that touches the network, and it runs
on a contributor's machine, never in a scan.

What it rewrites, per file: `cycles`, `source` and `checkedAt`. What it keeps: `id`, `name` and
`imagePatterns`, which are hand-curated: which image repositories really carry a product's own
version in their tag is a judgement endoflife.date does not make (strimzi/kafka tags lead with the
operator's version, not Kafka's, so it is deliberately absent from kafka.json).

The endoflife.date product is read from the file's own `source` URL
(https://endoflife.date/<product>), so a file is self-describing. A product with no file yet is
seeded from SEED below: add a row there, run this, review the diff, then run
`go run ./cmd/kube-upgrade-check catalog validate`. catalog/CHECKSUMS does not list these files;
it covers only the k8s-* catalogs the hosted backend vendors.

Cycle handling:
  - eolFrom is a date        -> "eol": that date (past or future; the scan decides which).
  - not EOL, no date yet     -> the cycle is kept with no "eol", so a supported version is told
                                apart from one the catalog has never heard of.
  - EOL, but no date given   -> dropped with a warning: a version we cannot date is reported as
                                "could not tell", never guessed.

Usage:
  python3 scripts/refresh-lifecycle.py            # refresh every file, seed missing ones
  python3 scripts/refresh-lifecycle.py redis php  # just these ids
  python3 scripts/refresh-lifecycle.py --dry-run  # print what would change, write nothing
"""

import datetime
import json
import os
import sys
import urllib.request

API = "https://endoflife.date/api/v1/products/{}"
HERE = os.path.dirname(os.path.abspath(__file__))
LIFECYCLE_DIR = os.path.join(HERE, "..", "catalog", "lifecycle")

# id -> (endoflife.date product, display name, image patterns).
#
# A pattern is compared with an image repository's last path segment and its last two segments,
# after Docker's own normalisation (node:22 is docker.io/library/node). A bare name is used only
# where it is unambiguous; "node" alone would also match calico/node and kindest/node, so Node.js
# is matched as library/node.
SEED = {
    "nodejs": ("nodejs", "Node.js", ["library/node", "bitnami/node"]),
    "python": ("python", "Python", ["python", "bitnami/python"]),
    "eclipse-temurin": ("eclipse-temurin", "Eclipse Temurin (Java)", ["eclipse-temurin"]),
    "amazon-corretto": ("amazon-corretto", "Amazon Corretto (Java)", ["amazoncorretto", "corretto"]),
    # The Docker Hub openjdk image was built from Oracle's OpenJDK builds, which are supported only
    # until the next feature release. The image itself is deprecated.
    "openjdk": ("openjdk-builds-from-oracle", "OpenJDK (Oracle builds)", ["openjdk"]),
    "go": ("go", "Go", ["golang", "bitnami/golang"]),
    "ruby": ("ruby", "Ruby", ["ruby", "bitnami/ruby"]),
    "php": ("php", "PHP", ["php", "bitnami/php-fpm"]),
    "dotnet": ("dotnet", ".NET", ["dotnet/aspnet", "dotnet/runtime", "dotnet/runtime-deps", "dotnet/sdk"]),
    "postgresql": ("postgresql", "PostgreSQL",
                   ["postgres", "bitnami/postgresql", "bitnami/postgresql-repmgr",
                    "postgis/postgis", "cloudnative-pg/postgresql"]),
    "mysql": ("mysql", "MySQL", ["mysql", "bitnami/mysql", "mysql/mysql-server"]),
    "mariadb": ("mariadb", "MariaDB", ["mariadb", "bitnami/mariadb", "bitnami/mariadb-galera"]),
    "redis": ("redis", "Redis",
              ["redis", "bitnami/redis", "bitnami/redis-cluster", "bitnami/redis-sentinel"]),
    "valkey": ("valkey", "Valkey", ["valkey/valkey", "bitnami/valkey", "bitnami/valkey-cluster"]),
    "mongodb": ("mongodb", "MongoDB",
                ["mongo", "bitnami/mongodb", "mongodb/mongodb-community-server",
                 "mongodb/mongodb-enterprise-server"]),
    "elasticsearch": ("elasticsearch", "Elasticsearch", ["elasticsearch", "bitnami/elasticsearch"]),
    "opensearch": ("opensearch", "OpenSearch", ["opensearchproject/opensearch", "bitnami/opensearch"]),
    "clickhouse": ("clickhouse", "ClickHouse",
                   ["clickhouse-server", "clickhouse/clickhouse-server", "bitnami/clickhouse"]),
    "kafka": ("apache-kafka", "Apache Kafka", ["apache/kafka", "apache/kafka-native", "bitnami/kafka"]),
    "rabbitmq": ("rabbitmq", "RabbitMQ", ["rabbitmq", "bitnami/rabbitmq"]),
    "memcached": ("memcached", "Memcached", ["memcached", "bitnami/memcached"]),
    "cassandra": ("apache-cassandra", "Apache Cassandra", ["cassandra", "bitnami/cassandra"]),
}


def fetch(product):
    req = urllib.request.Request(API.format(product), headers={"User-Agent": "kube-upgrade-check-catalog"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)["result"]


def cycles_from(result, product_id):
    out = []
    for rel in result.get("releases", []):
        name = str(rel.get("name", "")).strip()
        if not name:
            continue
        eol = rel.get("eolFrom")
        if eol:
            out.append({"cycle": name, "eol": eol})
        elif rel.get("isEol"):
            print(f"  warning: {product_id} {name} is end of life with no date; dropped", file=sys.stderr)
        else:
            out.append({"cycle": name})
    return out


def product_of(source):
    prefix = "https://endoflife.date/"
    if not source.startswith(prefix):
        raise ValueError(f"source {source!r} is not an endoflife.date page")
    return source[len(prefix):].strip("/")


def main(argv):
    dry_run = "--dry-run" in argv
    wanted = [a for a in argv if not a.startswith("--")]
    today = datetime.date.today().isoformat()
    os.makedirs(LIFECYCLE_DIR, exist_ok=True)

    ids = set(SEED)
    for name in os.listdir(LIFECYCLE_DIR):
        if name.endswith(".json"):
            ids.add(name[:-len(".json")])
    if wanted:
        unknown = set(wanted) - ids
        if unknown:
            print(f"unknown ids: {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        ids = set(wanted)

    failed = 0
    for pid in sorted(ids):
        path = os.path.join(LIFECYCLE_DIR, pid + ".json")
        if os.path.exists(path):
            with open(path) as f:
                doc = json.load(f)
            product = product_of(doc["source"])
        else:
            product, name, patterns = SEED[pid]
            doc = {"id": pid, "name": name, "imagePatterns": patterns}

        try:
            result = fetch(product)
        except Exception as exc:  # one product failing must not stop the rest
            print(f"  {pid}: fetch failed: {exc}", file=sys.stderr)
            failed += 1
            continue

        cycles = cycles_from(result, pid)
        if not cycles:
            print(f"  {pid}: no cycles returned; file left as it was", file=sys.stderr)
            failed += 1
            continue

        out = {
            "id": doc["id"],
            "name": doc["name"],
            "imagePatterns": doc["imagePatterns"],
            "cycles": cycles,
            "source": result.get("links", {}).get("html") or f"https://endoflife.date/{product}",
            "checkedAt": today,
        }
        text = json.dumps(out, indent=2) + "\n"
        print(f"  {pid}: {len(cycles)} cycles from {out['source']}")
        if not dry_run:
            with open(path, "w") as f:
                f.write(text)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
