{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE CPP #-}

module Test.Cardano.Base.Bytes (
  genByteArray,
  genByteString,
  genLazyByteString,
  genShortByteString,
) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as BSL
import Data.Primitive.ByteArray (ByteArray)
import Test.QuickCheck
import Test.QuickCheck.Gen (Gen (MkGen))
#if MIN_VERSION_bytestring(0,11,1)
import qualified Data.ByteString.Short as SBS
#else
import qualified Data.ByteString.Short.Internal as SBS
#endif
#if MIN_VERSION_random(1,3,0)
import System.Random (
  uniformByteArray,
  )
import System.Random.Stateful (
  runStateGen_,
  uniformByteStringM,
  uniformShortByteStringM,
 )
#else
import Cardano.Base.Bytes (byteArrayFromShortByteString)
import Control.Monad.ST (runST)
import System.Random.Stateful (
  StatefulGen (..),
  runStateGen_,
  uniformByteStringM,
 )
import Data.Primitive.ByteArray (copyByteArray, newPinnedByteArray, unsafeFreezeByteArray)
#endif

-- | This is an efficient `ByteArray` generator, that produces both pinned and unpinned arrays.
genByteArray :: Int -> Gen ByteArray
#if MIN_VERSION_random(1,3,0)
genByteArray n = do
  isPinned <- arbitrary
  MkGen $ \r _ -> fst $ uniformByteArray isPinned n r
#else
genByteArray n = do
  alternate <- elements [id, toPinned]
  alternate . byteArrayFromShortByteString <$> genShortByteString n
  where
    toPinned :: ByteArray -> ByteArray
    toPinned ba = runST $ do
      mba <- newPinnedByteArray n
      copyByteArray mba 0 ba 0 n
      unsafeFreezeByteArray mba
#endif

-- | This is an efficient `ByteString` generator, that also exercises sliced representation
genByteString :: Int -> Gen BS.ByteString
genByteString n = do
  before <- choose (0, 16)
  after <- choose (0, 16)
  BS.take n . BS.drop before
    <$> MkGen (\r _ -> runStateGen_ r $ uniformByteStringM (before + n + after))

-- | This is an efficient lazy `ByteString` generator, that produces many small chunks
genLazyByteString :: Int -> Gen BSL.ByteString
genLazyByteString = go []
  where
    go !acc k
      | k <= 0 = pure (BSL.fromChunks acc)
      | otherwise = do
          c <- choose (1, k)
          chunk <- genByteString c
          go (chunk : acc) (k - c)

genShortByteString :: Int -> Gen SBS.ShortByteString
#if MIN_VERSION_random(1,3,0)
genShortByteString n = MkGen $ \r _ -> runStateGen_ r $ uniformShortByteStringM n
#else
genShortByteString n = MkGen $ \r _ -> runStateGen_ r $ uniformShortByteString n
#endif
