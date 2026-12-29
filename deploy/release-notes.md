<!-- Replace this line with the most important changes for people who update. -->

See the [changelog](https://github.com/roxm337/MirsOx/blob/main/CHANGELOG.md) for all changes.

## Install or update

[Install on a server](https://github.com/roxm337/MirsOx/blob/main/guides/production.md) shows how to check the signature and set up the first site. To update an installation from an earlier archive, run `./mirsox update` with the new version.

## What is attached

- `mirsox-VERSION.tar.gz`: everything that a server needs. It names each image by its exact content.
- `mirsox-VERSION.tar.gz.sigstore.json`: the signature. It proves that GitHub built the archive from this repository at this tag.
- `mirsox-*.spdx.json`: the list of parts in our image, for vulnerability tools.
- `SHA256SUMS`: checksums of the files above.
