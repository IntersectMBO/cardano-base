{-# LANGUAGE TypeApplications #-}

-- | Property-based tests for 'Data.Bitmap.Strict'
module Test.Data.Bitmap.Strict (spec) where

import Data.Bitmap.Strict (Bitmap)
import qualified Data.Bitmap.Strict as Bitmap
import Data.Bits (setBit, shiftR, (.&.), (.|.))
import qualified Data.IntSet as IntSet
import Data.Primitive.ByteArray (byteArrayFromList, foldrByteArray)
import Data.Word (Word16, Word8)
import Test.Hspec (Spec, describe, it, shouldBe)
import Test.Hspec.QuickCheck (modifyMaxSuccess, prop)
import Test.QuickCheck (
  Gen,
  Property,
  choose,
  forAll,
  listOf,
  (===),
  (==>),
 )

spec :: Spec
spec =
  describe "Bitmap" $
    modifyMaxSuccess (* 100) $ do
      prop "prop_roundtrip_toIndices" prop_roundtrip_toIndices
      prop "prop_mkBitmapAcceptsRawByteArray" prop_mkBitmapAcceptsRawByteArray
      prop "prop_numSetBitsAgreesWithToIndices" prop_numSetBitsAgreesWithToIndices
      prop "prop_fromIndicesRejectsOutOfRange" prop_fromIndicesRejectsOutOfRange
      prop "prop_mkBitmapRejectsPaddingBit" prop_mkBitmapRejectsPaddingBit
      prop "prop_mkBitmapRejectsWrongLength" prop_mkBitmapRejectsWrongLength
      prop "prop_maskPaddingIgnoresPadding" prop_maskPaddingIgnoresPadding
      it "accepts empty bitmaps, including zero bits" $ do
        fmap Bitmap.toIndices (mkBitmapMaybe 0 []) `shouldBe` Just IntSet.empty
        fmap Bitmap.toIndices (mkBitmapMaybe 10 [0x00, 0x00]) `shouldBe` Just IntSet.empty
      it "mkBitmap rejects a negative number of bits" $
        fmap Bitmap.bitmapNumBits (mkBitmapMaybe (-3) []) `shouldBe` Nothing
      it "serialises MSB-first: index i is bit 7 - (i mod 8) of byte (i div 8)" $
        toBytes (fromIndicesOrFail 10 [0, 2, 9]) `shouldBe` [0xA0, 0x40]

-- * Properties

-- | Converting from indices to bitmap and back preserves the indices.
prop_roundtrip_toIndices :: Property
prop_roundtrip_toIndices =
  forAll genNumBits $ \n ->
    forAll (genIndices n) $ \indices ->
      IntSet.fromList (fromIntegral @Word16 @Int <$> indices)
        === Bitmap.toIndices (fromIndicesOrFail n indices)

-- | 'Bitmap.mkBitmap' accepts the bytes of any bitmap built by
-- 'Bitmap.fromIndices', and gives back the same bitmap.
prop_mkBitmapAcceptsRawByteArray :: Property
prop_mkBitmapAcceptsRawByteArray =
  forAll genNumBits $ \n ->
    forAll (genIndices n) $ \indices ->
      let bm = fromIndicesOrFail n indices
       in Bitmap.mkBitmap n (Bitmap.bitmapRawByteArray bm) === Just bm

-- | 'Bitmap.numSetBits' agrees with the size of 'Bitmap.toIndices'.
prop_numSetBitsAgreesWithToIndices :: Property
prop_numSetBitsAgreesWithToIndices =
  forAll genNumBits $ \n ->
    forAll (genIndices n) $ \indices ->
      let bm = fromIndicesOrFail n indices
       in Bitmap.numSetBits bm === IntSet.size (Bitmap.toIndices bm)

-- | 'Bitmap.fromIndices' rejects an index that is not below the number of
-- bits.
prop_fromIndicesRejectsOutOfRange :: Property
prop_fromIndicesRejectsOutOfRange =
  forAll genNumBits $ \n ->
    forAll (genIndices n) $ \indices ->
      forAll (choose (n, fromIntegral (maxBound :: Word16))) $ \bad ->
        fmap Bitmap.bitmapNumBits (Bitmap.fromIndices @_ @Maybe n (fromIntegral bad : indices))
          === Nothing

-- | 'Bitmap.mkBitmap' rejects a bit set beyond the last index.
prop_mkBitmapRejectsPaddingBit :: Property
prop_mkBitmapRejectsPaddingBit =
  forAll genNumBits $ \n ->
    forAll (genIndices n) $ \indices ->
      let strayBit = 6 - (n - 1) `rem` 8
          bytes = toBytes (fromIndicesOrFail n indices)
       in (n > 0 && strayBit >= 0) ==>
            mkBitmapMaybe n (init bytes <> [last bytes `setBit` strayBit]) === Nothing

-- | 'Bitmap.mkBitmap' rejects a byte array of the wrong length.
prop_mkBitmapRejectsWrongLength :: Property
prop_mkBitmapRejectsWrongLength =
  forAll genNumBits $ \n ->
    forAll (genIndices n) $ \indices ->
      let bytes = toBytes (fromIndicesOrFail n indices)
       in (n > 0) ==>
            (mkBitmapMaybe n (bytes <> [0x00]), mkBitmapMaybe n (drop 1 bytes))
              === (Nothing, Nothing)

-- | After 'Bitmap.maskPadding', 'Bitmap.mkBitmap' gives the same bitmap whatever
-- the padding bits, and still rejects a byte array of the wrong length.
prop_maskPaddingIgnoresPadding :: Property
prop_maskPaddingIgnoresPadding =
  forAll genNumBits $ \n ->
    forAll (genIndices n) $ \indices ->
      forAll (choose (0, 255)) $ \junk ->
        let bm = fromIndicesOrFail n indices
            bytes = toBytes bm
            padMask = 0xff `shiftR` (n `mod` 8)
            junked = init bytes <> [last bytes .|. (fromIntegral @Int junk .&. padMask)]
            clear = Bitmap.mkBitmap @Maybe n . Bitmap.maskPadding n . byteArrayFromList
         in (n `mod` 8 /= 0) ==>
              (clear junked, clear (bytes <> [0x00])) === (Just bm, Nothing)

-- * Generators

genNumBits :: Gen Int
genNumBits =
  choose (0, 10000)

genIndices :: Int -> Gen [Word16]
genIndices 0 = pure []
genIndices n = listOf (fromIntegral <$> choose (0, n - 1))

-- * Helpers

fromIndicesOrFail :: Int -> [Word16] -> Bitmap
fromIndicesOrFail n indices =
  case Bitmap.fromIndices n indices of
    Just bm -> bm
    Nothing -> error $ "fromIndicesOrFail: indices out of range for " <> show n <> " bits"

mkBitmapMaybe :: Int -> [Word8] -> Maybe Bitmap
mkBitmapMaybe n = Bitmap.mkBitmap n . byteArrayFromList

toBytes :: Bitmap -> [Word8]
toBytes = foldrByteArray (:) [] . Bitmap.bitmapRawByteArray
