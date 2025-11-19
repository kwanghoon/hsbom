{-# LANGUAGE OverloadedStrings #-}

module Main where

import System.Exit (exitWith, ExitCode(..))
import System.IO (hPutStrLn, stderr)
import qualified Data.Text as T
import qualified Data.Text.IO as TIO
import qualified Data.Map.Strict as Map
import Options.Applicative

import HSBOM.Types
import HSBOM.Database
import HSBOM.Parser
import HSBOM.Checker
import HSBOM.Report
import HSBOM.Downloader

data Command
    = BuildDB BuildDBOptions
    | Check CheckOptions
    | CheckPackage CheckPackageOptions
    | ListPackages

data BuildDBOptions = BuildDBOptions
    { buildOutput :: FilePath
    , buildCacheDir :: Maybe FilePath
    , buildUpdate :: Bool
    }

data CheckOptions = CheckOptions
    { checkProject :: Maybe FilePath
    , checkDatabase :: FilePath
    , checkFormat :: String
    , checkOutput :: Maybe FilePath
    }

data CheckPackageOptions = CheckPackageOptions
    { cpPackageName :: String
    , cpVersion :: Maybe String
    , cpResolver :: Maybe String
    , cpDatabase :: FilePath
    , cpFormat :: String
    , cpOutput :: Maybe FilePath
    }

-- | Parser for build-db command
buildDBParser :: Parser Command
buildDBParser = BuildDB <$> (BuildDBOptions
    <$> strOption
        ( long "output"
       <> short 'o'
       <> metavar "FILE"
       <> value "advisories.json"
       <> help "Output JSON file" )
    <*> optional (strOption
        ( long "cache-dir"
       <> metavar "DIR"
       <> help "Directory to cache cloned repository" ))
    <*> flag True False
        ( long "no-update"
       <> help "Do not update cached repository" ))

-- | Parser for check command
checkParser :: Parser Command
checkParser = Check <$> (CheckOptions
    <$> optional (strOption
        ( long "project"
       <> short 'p'
       <> metavar "PATH"
       <> help "Path to project directory or .cabal file" ))
    <*> strOption
        ( long "database"
       <> short 'd'
       <> metavar "FILE"
       <> value "advisories.json"
       <> help "Path to advisory database JSON" )
    <*> strOption
        ( long "format"
       <> short 'f'
       <> metavar "FORMAT"
       <> value "text"
       <> help "Output format: text or json" )
    <*> optional (strOption
        ( long "output"
       <> short 'o'
       <> metavar "FILE"
       <> help "Write report to file" )))

-- | Parser for check-package command
checkPackageParser :: Parser Command
checkPackageParser = CheckPackage <$> (CheckPackageOptions
    <$> strArgument
        ( metavar "PACKAGE"
       <> help "Package name to check" )
    <*> optional (strOption
        ( long "version"
       <> short 'v'
       <> metavar "VERSION"
       <> help "Specific version to check" ))
    <*> optional (strOption
        ( long "resolver"
       <> short 'r'
       <> metavar "RESOLVER"
       <> help "Stackage resolver (e.g., lts-22.0)" ))
    <*> strOption
        ( long "database"
       <> short 'd'
       <> metavar "FILE"
       <> value "advisories.json"
       <> help "Path to advisory database JSON" )
    <*> strOption
        ( long "format"
       <> short 'f'
       <> metavar "FORMAT"
       <> value "text"
       <> help "Output format: text or json" )
    <*> optional (strOption
        ( long "output"
       <> short 'o'
       <> metavar "FILE"
       <> help "Write report to file" )))

-- | Parser for list-packages command
listPackagesParser :: Parser Command
listPackagesParser = pure ListPackages

-- | Main command parser
commandParser :: Parser Command
commandParser = subparser
    ( command "build-db"
        (info buildDBParser (progDesc "Build advisory database from GitHub repository"))
   <> command "check"
        (info checkParser (progDesc "Check project for vulnerabilities"))
   <> command "check-package"
        (info checkPackageParser (progDesc "Check a Hackage/Stackage package for vulnerabilities"))
   <> command "list-packages"
        (info listPackagesParser (progDesc "List all packages with known vulnerabilities"))
    )

-- | Main program options
opts :: ParserInfo Command
opts = info (commandParser <**> helper)
    ( fullDesc
   <> progDesc "Haskell Security Bill of Materials - Vulnerability checker"
   <> header "hsbom - check Haskell projects for security vulnerabilities" )

-- | Execute build-db command
executeBuildDB :: BuildDBOptions -> IO ()
executeBuildDB options = do
    putStrLn "Building Haskell Security Advisory database..."
    db <- buildDatabase (buildCacheDir options) (buildUpdate options)
    saveDatabaseJSON (buildOutput options) db
    putStrLn $ "✓ Database successfully created: " ++ buildOutput options

-- | Execute check command
executeCheck :: CheckOptions -> IO ExitCode
executeCheck options = do
    putStrLn "Loading vulnerability database..."
    db <- buildDatabase Nothing False
    
    let projectPath = case checkProject options of
            Just path -> path
            Nothing -> "."
    
    putStrLn $ "Analyzing project at: " ++ projectPath
    dependencies <- parseCabalFile projectPath
    putStrLn $ "Found " ++ show (length dependencies) ++ " dependencies\n"
    
    putStrLn "Checking for vulnerabilities..."
    let matches = checkDependencies db dependencies
    
    let report = generateReport (checkFormat options) matches
    
    case checkOutput options of
        Just outPath -> do
            TIO.writeFile outPath report
            putStrLn $ "\nReport saved to: " ++ outPath
        Nothing -> do
            putStrLn ""
            TIO.putStrLn report
    
    return $ if null matches then ExitSuccess else ExitFailure 1

-- | Execute check-package command
executeCheckPackage :: CheckPackageOptions -> IO ExitCode
executeCheckPackage options = do
    putStrLn "Loading vulnerability database..."
    db <- buildDatabase Nothing False
    
    let packageName = T.pack (cpPackageName options)
    
    -- Download package
    result <- case (cpResolver options, cpVersion options) of
        (Just resolver, _) -> downloadStackagePackage (T.pack resolver) packageName
        (_, Just version) -> downloadHackagePackage packageName (Just $ T.pack version)
        _ -> downloadHackagePackage packageName Nothing
    
    case result of
        Left err -> do
            hPutStrLn stderr $ "Error: " ++ err
            return $ ExitFailure 1
        Right pkgInfo -> do
            let deps = pkgDependencies pkgInfo
            putStrLn $ "Found " ++ show (length deps) ++ " dependencies\n"
            
            putStrLn "Checking for vulnerabilities..."
            let matches = checkDependencies db deps
            
            let report = generateReport (cpFormat options) matches
            
            case cpOutput options of
                Just outPath -> do
                    TIO.writeFile outPath report
                    putStrLn $ "\nReport saved to: " ++ outPath
                Nothing -> do
                    putStrLn ""
                    TIO.putStrLn report
            
            return $ if null matches then ExitSuccess else ExitFailure 1

-- | Execute list-packages command
executeListPackages :: IO ()
executeListPackages = do
    putStrLn "Loading database..."
    db <- buildDatabase Nothing False
    
    let packages = Map.keys (dbPackageIndex db)
    putStrLn $ "\nTotal packages with advisories: " ++ show (length packages) ++ "\n"
    
    mapM_ (\pkg -> putStrLn $ "  " ++ show pkg) packages

-- | Main entry point
main :: IO ()
main = do
    cmd <- execParser opts
    exitCode <- case cmd of
        BuildDB options -> do
            executeBuildDB options
            return ExitSuccess
        Check options -> executeCheck options
        CheckPackage options -> executeCheckPackage options
        ListPackages -> do
            executeListPackages
            return ExitSuccess
    exitWith exitCode
