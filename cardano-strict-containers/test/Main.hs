module Main (main) where

import qualified Test.Data.Bitmap.Strict
import Test.Hspec (describe, hspec)

main :: IO ()
main = hspec $ describe "cardano-strict-containers" $ do
  Test.Data.Bitmap.Strict.spec
