# Pinned external Javadoc indexes

These package and element indexes are inputs to Javadoc's `-linkoffline` option. The generated
hyperlinks still point to the public documentation, but the build never fetches those sites to
discover packages. `manifest.json` records, for each index, the upstream versioned archive (or Java
API index URL), its SHA-256, and the SHA-256 of the checked-in index. Indexes are stored as UTF-8
with LF line endings; where the upstream line endings differ, the original index checksum is recorded
separately.

The Java, jsr305 and JSpecify indexes and their manifest entries are copies of Revetsec core's
(`src/main/javadoc/links/` in the core repository). `scripts/verify-core-drift.py` fails when they
differ from the pinned core commit, and it checks every index here against its recorded SHA-256.

The Soklet 4.2.0 index is the unmodified `element-list` from Maven Central's
`soklet-4.2.0-javadoc.jar`. The JAR matches Central's published `.sha1`.
The manifest records the SHA-256 of the JAR and the extracted index.

To upgrade a dependency, extract the index from that exact version's Javadoc JAR on Maven Central,
update the link target in `pom.xml` and the local directory, and record the new provenance and
checksums. Never fetch a mutable "latest" index during release packaging. A change to a shared index
is made in Revetsec core first, then copied here.

Java API links target Java 26, the pinned Javadoc JDK. The adapter requires Java 21 to build
and run. The Javadoc build treats warnings as errors and uses the locally generated core
documentation index. Ordinary test builds can pass `-Dmaven.javadoc.skip=true`.
