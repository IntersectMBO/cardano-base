module Test.Cardano.Base.BytesSpec (spec) where

import Cardano.Base.Bytes
import Data.Array.Byte (ByteArray)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as BSL
import qualified Data.ByteString.Short as SBS
import qualified Data.ByteString.Unsafe as BSU
import Data.Primitive.ByteArray (
  byteArrayContents,
  isByteArrayPinned,
  sizeofByteArray,
 )
import Data.Word (Word8)
import Foreign.Ptr (castPtr)
import qualified GHC.Exts as Exts
import Test.Cardano.Base.Bytes (
  genByteArray,
  genByteString,
  genLazyByteString,
  genShortByteString,
 )
import Test.Hspec (Spec, describe)
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

spec :: Spec
spec = describe "Bytes" $ do
  describe "ByteString" $ do
    conversionSpec
      (genSized genByteString)
      BS.unpack
      ("byteArrayFromByteString", byteArrayFromByteString)
      ("byteArrayToByteString", byteArrayToByteString)
    prop "byteArrayToByteString does not copy a pinned ByteArray" $
      forAll (genSized genByteArray) $ \ba ->
        sizeofByteArray ba > 0 && isByteArrayPinned ba ==>
          ioProperty $
            BSU.unsafeUseAsCString (byteArrayToByteString ba) $ \ptr ->
              pure (castPtr ptr === byteArrayContents ba)

  describe "ShortByteString" $
    conversionSpec
      (genSized genShortByteString)
      SBS.unpack
      ("byteArrayFromShortByteString", byteArrayFromShortByteString)
      ("byteArrayToShortByteString", byteArrayToShortByteString)

  describe "LazyByteString" $ do
    conversionSpec
      (genSized genLazyByteString)
      BSL.unpack
      ("byteArrayFromLazyByteString", byteArrayFromLazyByteString)
      ("byteArrayToLazyByteString", byteArrayToLazyByteString)
    prop "byteArrayToLazyByteString produces no empty chunks" $
      forAll (genSized genByteArray) $ \ba ->
        not (any BS.null (BSL.toChunks (byteArrayToLazyByteString ba)))

-- | Properties that every pair of conversions between a type @a@ and 'ByteArray' must
-- satisfy. Comparing against an independent list of bytes means that a pair of
-- conversions that are wrong in ways that cancel out (e.g. both reversing the bytes)
-- cannot pass by round-tripping alone.
conversionSpec ::
  (Eq a, Show a) =>
  -- | Generator for values of @a@
  Gen a ->
  -- | Reference conversion of @a@ to a list of bytes
  (a -> [Word8]) ->
  -- | Name and conversion to 'ByteArray'
  (String, a -> ByteArray) ->
  -- | Name and conversion from 'ByteArray'
  (String, ByteArray -> a) ->
  Spec
conversionSpec genA unpackA (fromName, fromA) (toName, toA) = do
  prop (fromName <> " preserves the bytes") $
    forAll genA $ \a ->
      Exts.toList (fromA a) === unpackA a
  prop (toName <> " preserves the bytes") $
    forAll genSizedByteArray $ \ba ->
      unpackA (toA ba) === Exts.toList ba
  prop (toName <> " . " <> fromName <> " == id") $
    forAll genA $ \a ->
      toA (fromA a) === a
  prop (fromName <> " . " <> toName <> " == id") $
    forAll genSizedByteArray $ \ba ->
      fromA (toA ba) === ba
  where
    genSizedByteArray = genSized genByteArray

-- | Use up to QuickCheck's size parameter as the number of bytes to generate.
genSized :: (Int -> Gen a) -> Gen a
genSized gen = sized $ \n -> choose (0, n) >>= gen
