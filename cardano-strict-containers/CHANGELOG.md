# Changelog for `cardano-strict-containers`

## 0.1.7.0

* Add `Data.Bitmap.Strict`: MSB-first bitmap over a `ByteArray` with a fixed
  number of bits (CIP-164 bit convention), well-formed by construction: exact
  length and zero padding bits. Build it with `fromIndices` or validate raw
  bytes with `mkBitmap`; read it with `toIndices`, `numSetBits`, `maxSetIndex`,
  `bitmapRawByteArray` and `bitmapNumBits`
* Add `Data.Bitmap.Strict.NonEmpty`: the same bitmap with at least one bit set,
  built with `fromIndices` or `mkNonEmptyBitmap`, or converted with `nonEmpty`
  and `toBitmap`; `toIndices` gives an `NEIntSet`
* Add `Data.Bitmap.Strict.Internal`, the representation shared by both

## 0.1.6.0

* Added to `Data.Sequence.Strict`:
  - `scanr`
  - `tails`
  - `inits`
  - `breakl`
  - `breakr`

### `testlib`

* Added `Arbitrary` instances for `StrictMaybe`, `StrictSeq`
* Initial release

## 0.1.5.0

* Added `Eq1`, `Ord1`, `Read1` and `Show1` instances for `StrictMaybe`
* Added `filter` function to `Data.Sequence.Strict`

## 0.1.4.0

* GHC-8.10 compatibility
* Added `takeWhileR` and `takeWhileL` to `Data.Sequence.Strict`

## 0.1.3.0

* Added `IsList` instance for `StrictSeq`

## 0.1.2.1

* Remove `development` flag: #372

## 0.1.2.0

* Added `ToCBOR` and `FromCBOR` instances for `StrictSeq`: [#361](https://github.com/input-output-hk/cardano-base/pull/361)

## 0.1.1.0

* Added instances of `Monoid` and `Semigroup` for `StrictMaybe`: [#314](https://github.com/input-output-hk/cardano-base/pull/314)

## 0.1.0.1

* Initial release
