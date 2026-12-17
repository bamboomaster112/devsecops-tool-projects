#!/usr/bin/env python3
"""Build "decoy" Java archives: valid .jar (zip) files that contain only Maven metadata.

Scanners such as Syft, Grype and Trivy identify a Java library from the
META-INF/maven/<group>/<artifact>/pom.properties file inside the jar, not from its
code. A decoy jar therefore shows up in an SBOM exactly like the real library, which
lets the labs reproduce famous vulnerable versions (Log4Shell, Spring4Shell, the
Equifax Struts bug) without downloading or shipping any vulnerable code.

    decoy_jar.py <out.jar> <groupId>:<artifactId>:<version>
    decoy_jar.py <out-fat.jar> --nest <inner.jar> [--nest <inner.jar> ...]

The second form builds a Spring Boot style "fat jar" that carries other jars under
BOOT-INF/lib/, which is where Log4j often hid in 2021.
"""
from __future__ import annotations

import sys
import zipfile
from pathlib import Path

MANIFEST = "Manifest-Version: 1.0\r\nCreated-By: kbx decoy_jar.py\r\n\r\n"


def plain(out: Path, coords: str) -> None:
    group, artifact, version = coords.split(":")
    props = f"groupId={group}\nartifactId={artifact}\nversion={version}\n"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as jar:
        jar.writestr("META-INF/MANIFEST.MF", MANIFEST)
        jar.writestr(f"META-INF/maven/{group}/{artifact}/pom.properties", props)
        jar.writestr("README.txt", "Decoy jar for a security lab. It contains no code.\n")


def fat(out: Path, inner: list[Path]) -> None:
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as jar:
        jar.writestr("META-INF/MANIFEST.MF",
                     MANIFEST.replace("\r\n\r\n", "\r\nMain-Class: org.springframework.boot.loader.JarLauncher\r\n\r\n"))
        for path in inner:
            jar.write(path, f"BOOT-INF/lib/{path.name}")


def main(argv: list[str]) -> int:
    if len(argv) == 3 and ":" in argv[2]:
        plain(Path(argv[1]), argv[2])
        return 0
    if len(argv) >= 4 and argv[2] == "--nest":
        inner = [Path(p) for flag, p in zip(argv[2::2], argv[3::2]) if flag == "--nest"]
        fat(Path(argv[1]), inner)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
