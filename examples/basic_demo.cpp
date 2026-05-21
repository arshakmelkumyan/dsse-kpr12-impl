#include "Index.h"

#include <iostream>
#include <vector>
#include <string>

static void printResults(const std::string& keyword,
                         const std::vector<int>& results)
{
    std::cout << "Search(\"" << keyword << "\") -> ";

    if (results.empty())
    {
        std::cout << "{}";
    }
    else
    {
        std::cout << "{ ";
        for (int id : results)
        {
            std::cout << id << " ";
        }
        std::cout << "}";
    }

    std::cout << '\n';
}

int main()
{
    SecureIndex index;

    std::cout << "Dynamic SSE basic demo\n";
    std::cout << "======================\n\n";

    index.addDocument(1, {"crypto", "database"});
    index.addDocument(2, {"crypto", "search"});
    index.addDocument(3, {"database", "security"});

    std::cout << "After insertion:\n";
    printResults("crypto", index.search("crypto"));
    printResults("database", index.search("database"));
    printResults("search", index.search("search"));

    std::cout << "\nDeleting document 1...\n";
    index.deleteDocument(1);

    std::cout << "\nAfter deletion:\n";
    printResults("crypto", index.search("crypto"));
    printResults("database", index.search("database"));
    printResults("search", index.search("search"));
    printResults("security", index.search("security"));

    return 0;
}