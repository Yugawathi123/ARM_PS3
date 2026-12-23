#!/usr/bin/env bash
# Downloads CIC-IDS2017 MachineLearningCSV (the flow features the network model is trained on) from the Hugging Face
# mirror c01dsnap/CIC-IDS2017 at a pinned commit, and checks every file against shared/network/cicids2017.SHA256SUMS.
# (The official UNB page asks for a registration form, so the mirror is used; same 8 CSV files, same sha256 as
# the ones the reported results were trained on.)
#   bash scripts/fetch_network_data.sh [target dir, default ~/yuga_data/cicids2017]     (~850 MB)
# Then: .venv/bin/python ml/network_model/train.py   and   ~/et-env/bin/python ml/network_model/export.py
set -euo pipefail
cd "$(dirname "$0")/.."
SHA=4e9edfa727f800b6f595bc2ee7420527156562b2
DIR=${1:-$HOME/yuga_data/cicids2017}
SUMS=$PWD/shared/network/cicids2017.SHA256SUMS
mkdir -p "$DIR"
while read -r _ f; do
  [[ -f $DIR/$f ]] || { echo "downloading $f"; curl -fL --retry 3 -o "$DIR/$f.part" \
      "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/$SHA/$f" && mv "$DIR/$f.part" "$DIR/$f"; }
done < "$SUMS"
echo "$SHA" > "$DIR/COMMIT"
cp "$SUMS" "$DIR/SHA256SUMS"
(cd "$DIR" && sha256sum -c SHA256SUMS)
