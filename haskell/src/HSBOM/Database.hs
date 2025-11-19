{-# LANGUAGE OverloadedStrings #-}

module HSBOM.Database
    ( buildDatabase
    , addAdvisory
    , getAdvisoriesForPackage
    , saveDatabaseJSON
    , emptyDatabase
    , toCycloneDX
    ) where

import qualified Data.Text as T
import qualified Data.Map.Strict as Map
import qualified Data.Aeson as A
import qualified Data.Aeson.Encode.Pretty as AP
import qualified Data.ByteString.Lazy as BL
import Data.Time (getCurrentTime, formatTime, defaultTimeLocale)
import Control.Monad (foldM)

import HSBOM.Types
import HSBOM.Parser (parseAdvisoryFile)
import HSBOM.Fetcher (fetchAdvisories, listAdvisoryFiles)

-- | Create empty database
emptyDatabase :: SBOMDatabase
emptyDatabase = SBOMDatabase
    { dbAdvisories = []
    , dbPackageIndex = Map.empty
    }

-- | Add advisory to database
addAdvisory :: Advisory -> SBOMDatabase -> SBOMDatabase
addAdvisory adv db =
    let advisories' = adv : dbAdvisories db
        packages = getAffectedPackages adv
        index' = foldl (\idx pkg -> 
            Map.insertWith (++) pkg [adv] idx) (dbPackageIndex db) packages
    in db { dbAdvisories = advisories', dbPackageIndex = index' }

-- | Get advisories affecting a package
getAdvisoriesForPackage :: T.Text -> SBOMDatabase -> [Advisory]
getAdvisoriesForPackage pkg db = 
    Map.findWithDefault [] pkg (dbPackageIndex db)

-- | Build database from repository
buildDatabase :: Maybe FilePath -> Bool -> IO SBOMDatabase
buildDatabase cacheDirMaybe update = do
    advisoriesDir <- fetchAdvisories cacheDirMaybe update
    advisoryFiles <- listAdvisoryFiles advisoriesDir
    
    putStrLn $ "Found " ++ show (length advisoryFiles) ++ " advisory files"
    
    db <- foldM processAdvisory emptyDatabase advisoryFiles
    
    putStrLn $ "Loaded " ++ show (length $ dbAdvisories db) ++ " advisories"
    putStrLn $ "Indexed " ++ show (Map.size $ dbPackageIndex db) ++ " packages"
    
    return db
  where
    processAdvisory db path = do
        result <- parseAdvisoryFile path
        case result of
            Left err -> do
                putStrLn $ "Warning: Failed to parse " ++ path ++ ": " ++ err
                return db
            Right adv -> return $ addAdvisory adv db

-- | Convert database to CycloneDX 1.5 format
toCycloneDX :: SBOMDatabase -> IO A.Value
toCycloneDX db = do
    timestamp <- getCurrentTime
    let timestampStr = T.pack $ formatTime defaultTimeLocale "%Y-%m-%dT%H:%M:%S%QZ" timestamp
    
    -- Flatten: one vulnerability entry per affected package
    let vulnerabilities = concatMap advisoryToVulnerabilities (dbAdvisories db)
    
    return $ A.object
        [ "bomFormat" A..= ("CycloneDX" :: T.Text)
        , "specVersion" A..= ("1.5" :: T.Text)
        , "version" A..= (1 :: Int)
        , "metadata" A..= A.object
            [ "timestamp" A..= timestampStr
            , "tools" A..= [A.object
                [ "name" A..= ("hsbom" :: T.Text)
                , "version" A..= ("0.1.0" :: T.Text)
                ]]
            ]
        , "vulnerabilities" A..= vulnerabilities
        ]

-- | Convert advisory to multiple vulnerability entries (one per affected package)
advisoryToVulnerabilities :: Advisory -> [A.Value]
advisoryToVulnerabilities adv = map (affectedPackageToVulnerability adv) (advAffected adv)

-- | Convert one affected package to a vulnerability entry
affectedPackageToVulnerability :: Advisory -> AffectedPackage -> A.Value
affectedPackageToVulnerability adv pkg = A.object $
    [ "id" A..= advId adv
    , "source" A..= A.object
        [ "name" A..= ("Haskell Security Advisory Database" :: T.Text)
        , "url" A..= ("https://github.com/haskell/security-advisories" :: T.Text)
        ]
    ] ++ ratingsPart ++ cwesPart ++ descPart ++ recPart ++ advisoriesPart ++ aliasesPart ++ affectsPart
  where
    ratingsPart = 
        if T.null (apCvss pkg)
        then []
        else ["ratings" A..= [A.object
                [ "method" A..= ("CVSSv3" :: T.Text)
                , "vector" A..= apCvss pkg
                , "score" A..= (9.0 :: Double) -- Would need proper CVSS parsing
                ]]]
    
    cwesPart = 
        let cwes = [A.object ["cwe" A..= cweId] | cweId <- advCwe adv]
        in if null cwes then [] else ["cwes" A..= cwes]
    
    descPart = 
        let desc = T.take 200 $ advSummary adv
        in if T.null desc then [] else ["description" A..= desc]
    
    recPart = 
        let rec = T.take 500 $ advDetails adv
        in if T.null rec then [] else ["recommendation" A..= rec]
    
    advisoriesPart =
        let refs = [A.object ["url" A..= refUrl ref] | ref <- advReferences adv]
        in if null refs then [] else ["advisories" A..= refs]
    
    aliasesPart =
        if null (advAliases adv)
        then []
        else ["aliases" A..= advAliases adv]
    
    affectsPart =
        ["affects" A..= [affectedToCycloneDX pkg]]

-- | Convert affected package to CycloneDX format
affectedToCycloneDX :: AffectedPackage -> A.Value
affectedToCycloneDX pkg = A.object
    [ "ref" A..= purl
    , "versions" A..= map versionRangeToCycloneDX (apVersions pkg)
    ]
  where
    purl = case apPackage pkg of
        Just name -> "pkg:hackage/" <> name
        Nothing -> case apGhcComponent pkg of
            Just comp -> "pkg:hackage/ghc:" <> comp
            Nothing -> "pkg:hackage/unknown"

-- | Convert version range to CycloneDX format
versionRangeToCycloneDX :: VersionRange -> A.Value
versionRangeToCycloneDX range = A.object $
    introducedPart ++ fixedPart
  where
    introducedPart = case vrIntroduced range of
        Just v -> ["introduced" A..= v]
        Nothing -> []
    fixedPart = case vrFixed range of
        Just v -> ["fixed" A..= v]
        Nothing -> []

-- | Save database as CycloneDX JSON
saveDatabaseJSON :: FilePath -> SBOMDatabase -> IO ()
saveDatabaseJSON path db = do
    cyclonedx <- toCycloneDX db
    let json = AP.encodePretty cyclonedx
    BL.writeFile path json
    putStrLn $ "Database saved to " ++ path
