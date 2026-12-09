# 2. Pre-processing

**What:** format-specific unpacking, no generic carving. A squashfs 4.0 superblock (`hsqs`) is found at any
offset, checked field by field and extracted with `unsquashfs`; an ESP32 app image (magic `0xE9`) is split into
segments and its `esp_app_desc_t` (magic `0xABCD5432`) is read. Nothing inside an image is ever executed.
An image in any other format is reported as UNVERIFIABLE with its entropy profile instead of being guessed.

**Input:** one firmware image. **Output:** the unpacked content in a work directory plus a JSON summary
(format, offset, SHA-256, layers, reason when not verifiable).

```sh
bash safeiot/2_preprocess/triadbom/unpack.sh IMAGE WORKDIR    # exit 1 = unsupported format
```

`triadbom scan` runs this step itself; the script exists for pipelines that keep the stages apart. New formats
are added as a module in `triadbom/unpack/` that returns an `UnpackResult`.
