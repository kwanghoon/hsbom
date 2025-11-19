module Main (main) where

import Test.Hspec
import qualified HSBOM.ParserSpec
import qualified HSBOM.CheckerSpec

main :: IO ()
main = hspec $ do
    describe "HSBOM.Parser" HSBOM.ParserSpec.spec
    describe "HSBOM.Checker" HSBOM.CheckerSpec.spec
